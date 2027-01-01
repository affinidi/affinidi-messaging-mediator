//! Per-request metrics + structured access-logging middleware.
//!
//! A single `axum::middleware::from_fn` layer that, for every routed request:
//! - tracks in-flight requests (gauge), total requests (counter), and request
//!   duration (histogram) — the `http_requests_*` metrics defined in
//!   [`super::metrics`];
//! - emits one structured `tracing` event (target `http_access`) with the
//!   matched route, status, and latency. The request id, method and path come
//!   from the request span the `TraceLayer` in `server.rs` opens around it
//!   (which logs no request or response events of its own), so they are not
//!   repeated in the event. This is the mediator's only access log.
//!
//! **Level:** a routine success on a high-volume route (`QUIET_ROUTES`:
//! sending and deleting messages, the WebSocket upgrade, the login challenge,
//! the DIDComm login and the token refresh) is DEBUG; so is a 503 carrying `Retry-After`, a pacing refusal its gate
//! already logs (rate-limited) itself. Everything else, and any request
//! slower than `SLOW_REQUEST`, is INFO.
//!
//! **Cancellation:** a request whose client goes away before the response is
//! ready has its future dropped mid-flight. The accounting lives in a drop
//! guard (`InFlight`), so the in-flight gauge is always given back, and the
//! request is still counted and logged, with the outcome `cancelled` in place
//! of a status code.
//!
//! **Cardinality and privacy:** the metric `route` label and the logged route
//! are the axum [`MatchedPath`] (the route *template*, e.g. `/inbound`), never
//! the raw URI — so path parameters can't blow up the Prometheus series count,
//! and a query string (`/oob?_oobid=…`, whose id is all it takes to fetch an
//! invitation) never reaches the log. Requests that don't match a route (404s)
//! are bucketed under a single `unmatched` label, and methods outside the HTTP
//! specifications under a single `other`.
//!
//! Wired as the innermost layer in `server.rs`, so it runs after the request-id
//! layer has stamped the id and inside the router where `MatchedPath` is set.

use axum::{
    extract::MatchedPath, extract::Request, http::Method, middleware::Next, response::Response,
};
use std::time::{Duration, Instant};
use tracing::{debug, info};

use super::metrics::names;

/// Routes whose successful requests are logged at DEBUG. Matched on the end
/// of the route template, so the API prefix does not matter.
///
/// - `/inbound`, `/delete`: clients send and delete messages on them
///   continuously, and a line per request was a fifth of the log.
/// - `/ws`: the upgrade (`101`, or `200` over HTTP/2) is recorded at INFO by
///   the socket's own `ws.connected` line, which names the DID; the access
///   line repeated it.
/// - `/authenticate/refresh`: every session refreshes its token on a timer
///   (about every 12 minutes with the default lifetimes).
/// - `/authenticate/challenge`: every login and every reconnect starts with
///   one; it was the largest INFO line of a staging log.
/// - `/authenticate`: the DIDComm login, recorded at INFO by its own
///   `Authentication successful` line. The TSP login (`/tsp/authenticate`,
///   see [`LOUD_ROUTES`]) has no such line, so its access line stays INFO.
pub(crate) const QUIET_ROUTES: &[&str] = &[
    "/inbound",
    "/delete",
    "/ws",
    "/authenticate/refresh",
    "/authenticate/challenge",
    "/authenticate",
];

/// Routes a [`QUIET_ROUTES`] suffix would match that stay INFO.
const LOUD_ROUTES: &[&str] = &["/tsp/authenticate"];

/// Whether a route's successful requests are logged at DEBUG.
fn quiet_route(route: &str) -> bool {
    QUIET_ROUTES.iter().any(|r| route.ends_with(r))
        && !LOUD_ROUTES.iter().any(|r| route.ends_with(r))
}

/// A request at least this slow is logged at INFO whatever its route.
pub(crate) const SLOW_REQUEST: Duration = Duration::from_millis(1000);

/// Whether a finished request's access line is INFO (`true`) or DEBUG.
pub(crate) fn access_at_info(route: &str, outcome: &str, paced: bool, latency: Duration) -> bool {
    if latency >= SLOW_REQUEST {
        return true;
    }
    if paced {
        return false;
    }
    // `101 Switching Protocols` is how a WebSocket upgrade succeeds.
    let success = outcome.len() == 3 && (outcome.starts_with('2') || outcome == "101");
    !(success && quiet_route(route))
}

/// Label value used when a request matches no route (e.g. a 404).
const UNMATCHED_ROUTE: &str = "unmatched";

/// The `status` label (and logged outcome) of a request whose future was
/// dropped before it produced a response — normally a client that
/// disconnected.
pub(crate) const CANCELLED_OUTCOME: &str = "cancelled";

/// The `method` label of a request whose method is none of the known ones.
const OTHER_METHOD: &str = "other";

/// The `method` label for `method`: a method the HTTP specifications define
/// (RFC 9110, and PATCH), or [`OTHER_METHOD`].
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::DELETE => "DELETE",
        Method::CONNECT => "CONNECT",
        Method::OPTIONS => "OPTIONS",
        Method::TRACE => "TRACE",
        Method::PATCH => "PATCH",
        _ => OTHER_METHOD,
    }
}

/// Middleware: record HTTP request metrics and emit a structured access log.
pub async fn track_request(req: Request, next: Next) -> Response {
    // Route *template* (bounded cardinality), not the raw path.
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| UNMATCHED_ROUTE.to_owned());
    let guard = InFlight::start(method_label(req.method()), route);
    let response = next.run(req).await;
    // A 503 with `Retry-After` is a pacing refusal (a full queue, a busy
    // store), logged where it was made.
    let paced = response.status() == http::StatusCode::SERVICE_UNAVAILABLE
        && response.headers().contains_key(http::header::RETRY_AFTER);
    guard.finish_paced(&response.status().as_u16().to_string(), paced);
    response
}

/// One request in flight. Created when the request enters, it holds one unit
/// of the in-flight gauge until it is finished or dropped, and records the
/// request exactly once either way.
pub(crate) struct InFlight {
    start: Instant,
    method: &'static str,
    route: String,
    paced: bool,
    done: bool,
}

impl InFlight {
    pub(crate) fn start(method: &'static str, route: String) -> Self {
        metrics::gauge!(names::HTTP_REQUESTS_IN_FLIGHT).increment(1.0);
        Self {
            start: Instant::now(),
            method,
            route,
            paced: false,
            done: false,
        }
    }

    /// The request produced a response with this status.
    #[cfg(test)]
    pub(crate) fn finish(self, status: &str) {
        self.finish_paced(status, false);
    }

    /// As [`Self::finish`]; `paced` marks a refusal that told the client when
    /// to retry, which its own gate logs.
    pub(crate) fn finish_paced(mut self, status: &str, paced: bool) {
        self.paced = paced;
        self.record(status);
    }

    fn record(&mut self, outcome: &str) {
        if std::mem::replace(&mut self.done, true) {
            return;
        }
        metrics::gauge!(names::HTTP_REQUESTS_IN_FLIGHT).decrement(1.0);
        let latency = self.start.elapsed();
        metrics::counter!(
            names::HTTP_REQUESTS_TOTAL,
            "method" => self.method,
            "route" => self.route.clone(),
            "status" => outcome.to_owned(),
        )
        .increment(1);
        metrics::histogram!(
            names::HTTP_REQUEST_DURATION_SECONDS,
            "method" => self.method,
            "route" => self.route.clone(),
        )
        .record(latency.as_secs_f64());

        // The request id, method and path are on the enclosing request span
        // (`server::request_span`); repeating them here doubled the line.
        let latency_ms = latency.as_millis() as u64;
        if outcome == CANCELLED_OUTCOME {
            info!(
                target: "http_access",
                route = %self.route,
                outcome = CANCELLED_OUTCOME,
                latency_ms,
                "http request cancelled before a response"
            );
        } else if access_at_info(&self.route, outcome, self.paced, latency) {
            info!(
                target: "http_access",
                route = %self.route,
                status = %outcome,
                latency_ms,
                "http request completed"
            );
        } else {
            debug!(
                target: "http_access",
                route = %self.route,
                status = %outcome,
                latency_ms,
                "http request completed"
            );
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        // Finished requests have already been recorded; anything else was
        // dropped mid-flight.
        self.record(CANCELLED_OUTCOME);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routine_successes_on_message_routes_are_quiet() {
        let fast = Duration::from_millis(3);
        assert!(!access_at_info("/mediator/v1/inbound", "200", false, fast));
        assert!(!access_at_info("/mediator/v1/delete", "204", false, fast));
        // A failure, another route, or a slow request stays at INFO.
        assert!(access_at_info("/mediator/v1/inbound", "400", false, fast));
        assert!(access_at_info("/mediator/v1/oob", "200", false, fast));
        assert!(access_at_info(
            "/mediator/v1/inbound",
            "200",
            false,
            SLOW_REQUEST
        ));
        // A pacing refusal is logged by its gate.
        assert!(!access_at_info("/mediator/v1/inbound", "503", true, fast));
        assert!(access_at_info("/mediator/v1/inbound", "503", false, fast));
    }

    /// The WebSocket upgrade (`ws.connected` records it) and the routine
    /// token refresh are DEBUG when they succeed; a refusal or a slow one
    /// stays INFO.
    #[test]
    fn websocket_upgrades_and_token_refreshes_are_quiet() {
        let fast = Duration::from_millis(3);
        for ok in ["101", "200"] {
            assert!(!access_at_info("/mediator/v1/ws", ok, false, fast), "{ok}");
            assert!(!access_at_info("/ws", ok, false, fast), "{ok}");
        }
        assert!(!access_at_info(
            "/mediator/v1/authenticate/refresh",
            "200",
            false,
            fast
        ));
        for refused in ["400", "401", "403", "429", "500"] {
            assert!(access_at_info("/mediator/v1/ws", refused, false, fast));
            assert!(access_at_info(
                "/mediator/v1/authenticate/refresh",
                refused,
                false,
                fast
            ));
        }
        assert!(access_at_info(
            "/mediator/v1/authenticate/refresh",
            "200",
            false,
            SLOW_REQUEST
        ));
    }

    /// The login challenge and the DIDComm login are DEBUG when they succeed
    /// (`Authentication successful` records the login); a failure or a slow
    /// one stays INFO, and so does the TSP login, which has no line of its
    /// own.
    #[test]
    fn login_challenges_and_didcomm_logins_are_quiet() {
        let fast = Duration::from_millis(3);
        for route in [
            "/mediator/v1/authenticate/challenge",
            "/authenticate/challenge",
            "/mediator/v1/authenticate",
            "/authenticate",
        ] {
            assert!(!access_at_info(route, "200", false, fast), "{route}");
            for refused in ["400", "401", "403", "429", "500"] {
                assert!(access_at_info(route, refused, false, fast), "{route}");
            }
            assert!(access_at_info(route, "200", false, SLOW_REQUEST), "{route}");
        }
        assert!(access_at_info(
            "/mediator/v1/tsp/authenticate",
            "200",
            false,
            fast
        ));
    }
    use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};

    /// What was recorded since the last look. The debugging recorder resets
    /// each counter and gauge as it is read, so these are changes.
    #[derive(Debug, Default, PartialEq)]
    struct Recorded {
        in_flight: f64,
        cancelled: u64,
        ok: u64,
    }

    fn recorded(snapshotter: &Snapshotter) -> Recorded {
        let mut seen = Recorded::default();
        for (key, _, _, value) in snapshotter.snapshot().into_vec() {
            let status = key
                .key()
                .labels()
                .find(|l| l.key() == "status")
                .map(|l| l.value().to_string());
            match (key.key().name(), value) {
                (names::HTTP_REQUESTS_IN_FLIGHT, DebugValue::Gauge(g)) => {
                    seen.in_flight += g.into_inner()
                }
                (names::HTTP_REQUESTS_TOTAL, DebugValue::Counter(c)) => match status.as_deref() {
                    Some(CANCELLED_OUTCOME) => seen.cancelled += c,
                    Some("200") => seen.ok += c,
                    _ => {}
                },
                _ => {}
            }
        }
        seen
    }

    fn change(in_flight: f64, cancelled: u64, ok: u64) -> Recorded {
        Recorded {
            in_flight,
            cancelled,
            ok,
        }
    }

    /// A request dropped mid-flight (its client went away) gives its unit of
    /// the in-flight gauge back and is counted as `cancelled`; it used to
    /// leave the gauge one higher for good and record nothing.
    #[test]
    fn a_dropped_request_is_given_back_and_counted_as_cancelled() {
        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || {
            let dropped = InFlight::start("GET", "/fetch".into());
            assert_eq!(recorded(&snapshotter), change(1.0, 0, 0));
            drop(dropped);
            assert_eq!(recorded(&snapshotter), change(-1.0, 1, 0));

            InFlight::start("GET", "/fetch".into()).finish("200");
            assert_eq!(recorded(&snapshotter), change(0.0, 0, 1));
        });
    }

    /// Dropping the future that runs the middleware, as hyper does when a
    /// client disconnects, records the request as cancelled.
    #[tokio::test]
    async fn a_cancelled_request_future_is_recorded() {
        use axum::{Router, body::Body, routing::get};
        use tower::ServiceExt;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let app = Router::new()
            .route("/slow", get(std::future::pending::<&'static str>))
            .layer(axum::middleware::from_fn(track_request));
        let request = Request::builder().uri("/slow").body(Body::empty()).unwrap();
        let outcome =
            tokio::time::timeout(std::time::Duration::from_millis(50), app.oneshot(request)).await;
        assert!(outcome.is_err(), "the handler never answers");
        assert_eq!(recorded(&snapshotter), change(0.0, 1, 0));
    }

    /// Requests are counted under a fixed set of methods and routes, whatever
    /// method or path they name.
    #[tokio::test]
    async fn requests_are_counted_under_known_methods_and_routes_only() {
        use axum::{Router, body::Body, routing::get};
        use std::collections::BTreeSet;
        use tower::ServiceExt;

        let recorder = DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let app = Router::new()
            .route("/fetch/{id}", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(track_request));
        let send = |method: String, uri: String| {
            let request = Request::builder()
                .method(method.as_str())
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            app.clone().oneshot(request)
        };
        for i in 0..500 {
            send(format!("MADE-UP-{i}"), format!("/fetch/{i}"))
                .await
                .unwrap();
            send(format!("MADE-UP-{i}"), format!("/nowhere/{i}"))
                .await
                .unwrap();
            send("GET".into(), format!("/fetch/{i}")).await.unwrap();
        }
        send("M".repeat(100_000), "/fetch/1".into()).await.unwrap();

        let mut series = BTreeSet::new();
        for (key, _, _, _) in snapshotter.snapshot().into_vec() {
            let key = key.key();
            let label = |name: &str| {
                key.labels()
                    .find(|l| l.key() == name)
                    .map(|l| l.value().to_string())
                    .unwrap_or_default()
            };
            if key.name() == names::HTTP_REQUESTS_TOTAL
                || key.name() == names::HTTP_REQUEST_DURATION_SECONDS
            {
                series.insert((key.name().to_string(), label("method"), label("route")));
            }
        }
        let labels = [
            ("GET", "/fetch/{id}"),
            (OTHER_METHOD, "/fetch/{id}"),
            (OTHER_METHOD, UNMATCHED_ROUTE),
        ];
        let expected: BTreeSet<_> = [
            names::HTTP_REQUESTS_TOTAL,
            names::HTTP_REQUEST_DURATION_SECONDS,
        ]
        .into_iter()
        .flat_map(|name| {
            labels.map(|(method, route)| (name.to_string(), method.to_string(), route.to_string()))
        })
        .collect();
        assert_eq!(series, expected);
    }
}
