//! The mediator's INFO-and-above logs name a customer by a keyed pseudonym,
//! never by raw DID or by its SHA-256 (which anyone holding the DID can
//! compute).
//!
//! Installs a process-wide subscriber that captures the mediator's log lines,
//! so this binary keeps a process of its own.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator_common::{did_identity::did_hash, log_pseudonym};
use affinidi_messaging_test_mediator::{TestEnvironment, TestMediator, TestUser};
use serde_json::{Value, json};
use uuid::Uuid;

const PICKUP: &str = "https://didcomm.org/messagepickup/3.0";

/// Everything the mediator crates log at INFO and above.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture() -> &'static Capture {
    static CAPTURE: OnceLock<Capture> = OnceLock::new();
    CAPTURE.get_or_init(|| {
        let capture = Capture::default();
        let writer = capture.clone();
        // Mediator crates only: the SDK client in this process may log DIDs.
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "affinidi_messaging_mediator=info",
            ))
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .init();
        capture
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn to_mediator(env: &TestEnvironment, from: &TestUser, typ: &str, body: Value) -> Message {
    let mut msg = Message::build(Uuid::new_v4().to_string(), typ.to_string(), body)
        .from(from.did.clone())
        .to(env.mediator.did().to_string())
        .created_time(now())
        .expires_time(now() + 60)
        .finalize();
    msg.extra.insert("return_route".into(), json!("all"));
    msg
}

/// Authcrypt `msg` from `user` and POST it to `/inbound`. Returns the status.
async fn post(env: &TestEnvironment, user: &TestUser, msg: &Message) -> u16 {
    let packed = env
        .atm
        .pack_encrypted(msg, env.mediator.did(), Some(&user.did), None)
        .await
        .expect("authcrypt")
        .0;
    let tokens = env
        .tdk
        .authentication()
        .authenticate(user.did.clone(), env.mediator.did().to_string(), 3, None)
        .await
        .expect("authenticate");
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("client")
        .post(format!("{}inbound", env.mediator.endpoint()))
        .bearer_auth(&tokens.access_token)
        .header("content-type", "application/json")
        .body(packed)
        .send()
        .await
        .expect("POST /inbound")
        .status()
        .as_u16()
}

#[tokio::test]
async fn ping_and_pickup_log_the_sender_pseudonym_not_the_did() {
    let logs = capture();
    let env = TestEnvironment::new(TestMediator::spawn().await.expect("spawn mediator"))
        .await
        .expect("environment");
    let alice = env.add_user("log-privacy-alice").await.unwrap();

    let requests = [
        (
            "https://didcomm.org/trust-ping/2.0/ping".to_string(),
            json!({ "response_requested": true }),
        ),
        (
            "https://didcomm.org/discover-features/2.0/queries".to_string(),
            json!({ "queries": [{ "feature-type": "protocol", "match": "*" }] }),
        ),
        (
            format!("{PICKUP}/status-request"),
            json!({ "recipient_did": alice.did }),
        ),
        (
            format!("{PICKUP}/live-delivery-change"),
            json!({ "live_delivery": false }),
        ),
        (
            format!("{PICKUP}/delivery-request"),
            json!({ "recipient_did": alice.did, "limit": 10 }),
        ),
    ];
    for (typ, body) in requests {
        let status = post(&env, &alice, &to_mediator(&env, &alice, &typ, body)).await;
        assert!(status < 500, "{typ} answered {status}");
    }

    let text = logs.text();
    let hash = did_hash(&alice.did);
    // The key the mediator installed when it started, in this process.
    let pseudonym = log_pseudonym::of_did(&alice.did).to_string();
    for line in [
        "ping received",
        "Discover Features query received from",
        "pickup.delivery_request",
    ] {
        assert!(
            text.lines()
                .any(|l| l.contains(line) && l.contains(&pseudonym)),
            "expected a `{line}` line naming the sender's pseudonym:\n{text}"
        );
    }
    // A client re-asserting live delivery is DEBUG: not in an INFO log. So
    // is the status request, which clients poll every ~30 s.
    for quiet in ["pickup.live_delivery", "pickup.status_request"] {
        assert!(
            !text.contains(quiet),
            "`{quiet}` is logged at INFO:\n{text}"
        );
    }
    assert!(
        !text.contains(&alice.did),
        "a mediator log line carries the sender's raw DID:\n{text}"
    );
    assert!(
        !text.contains(&hash),
        "a mediator log line carries the sender's raw DID hash:\n{text}"
    );
}
