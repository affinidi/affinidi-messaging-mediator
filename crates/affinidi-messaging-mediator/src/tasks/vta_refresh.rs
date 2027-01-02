//! Periodic VTA secrets refresh.
//!
//! Long-lived background task that re-runs the VTA boot flow on a
//! configurable cadence. Two roles:
//!
//! 1. **Cache freshness** — without this task, the cache is written
//!    once at boot and never refreshed; after one TTL window the next
//!    reboot has to round-trip the VTA to get fresh secrets. With it,
//!    the cache stays within TTL as long as the VTA is reachable, so
//!    a reboot during a temporary VTA outage still has a usable cache.
//!
//! 2. **Circular-bootstrap convergence** — when `vta_bootstrap`
//!    detected a VTA self-mediation loop and booted from cache without
//!    contacting the VTA, this task is the path that re-fetches once
//!    the listener is up, through this mediator's own store
//!    (`tasks::vta_loopback`) and never by dialling ourselves.
//!
//! Behaviour:
//! - Fire-and-forget: the mediator keeps serving even when refresh
//!   fails. The cache is the durable state; runtime keys persist
//!   across failures.
//! - Interval: `clamp(cache_ttl / 4, 5min, 1h)`. When `cache_ttl == 0`
//!   (no expiry), defaults to 6 hours.
//! - On failure: log a warning, wait the next interval. No exponential
//!   backoff — the cadence is already conservative.

use crate::common::config::{
    OperatingSecret, is_did_update_key, key_binding, vta_cache::MediatorSecretCache,
};
use crate::common::metrics::names;
use crate::common::vta_routes::VtaRoutes;
use affinidi_messaging_mediator_common::MediatorSecrets;
use affinidi_secrets_resolver::{SecretsResolver, ThreadedSecretsResolver, secrets::Secret};
use std::{
    borrow::Cow,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use vta_sdk::integration::{self, FallbackReason, SecretSource, VtaServiceConfig};

/// Default refresh interval when `cache_ttl == 0` (no-expiry policy).
/// Picks a sensible cadence so the cache still tracks the latest VTA
/// state without being aggressive.
const DEFAULT_INTERVAL_SECS: u64 = 6 * 3600;

/// Lower bound on refresh cadence — running more often than every 5
/// minutes is unnecessary churn for any reasonable TTL.
const MIN_INTERVAL_SECS: u64 = 5 * 60;

/// Upper bound — even with a multi-day TTL, we want to refresh at
/// least hourly so the cache never drifts more than an hour from the
/// VTA's current view.
const MAX_INTERVAL_SECS: u64 = 3600;

/// After a boot from the cached bundle, how long the refresh task waits
/// before its first fetch: long enough for the listener to be up (a
/// self-mediated VTA is reached through it), short enough that keys the VTA
/// published since the cache was written (a posture change, a rotation) are
/// installed within seconds rather than a full interval later.
const CACHED_BOOT_FIRST_TICK: Duration = Duration::from_secs(15);

/// While the mediator still runs on the cached bundle it booted from, the
/// longest wait between fetches.
const CACHED_BOOT_RETRY: Duration = Duration::from_secs(MIN_INTERVAL_SECS);

/// Compute the refresh interval from the configured cache TTL.
/// `cache_ttl_secs == 0` means no expiry; use [`DEFAULT_INTERVAL_SECS`].
pub(crate) fn interval_for_ttl(cache_ttl_secs: u64) -> Duration {
    if cache_ttl_secs == 0 {
        return Duration::from_secs(DEFAULT_INTERVAL_SECS);
    }
    let raw = cache_ttl_secs / 4;
    Duration::from_secs(raw.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS))
}

/// How long to wait before the next refresh: `interval` once fresh keys are
/// installed; sooner while the mediator runs on the cached bundle it booted
/// from (see [`VtaRefresher::booted_from_cache`]).
fn next_wait(interval: Duration, first: bool, fresh: bool) -> Duration {
    match (fresh, first) {
        (true, _) => interval,
        (false, true) => CACHED_BOOT_FIRST_TICK.min(interval),
        (false, false) => CACHED_BOOT_RETRY.min(interval),
    }
}

/// Inputs the refresh task needs. Built at config-load time and held
/// in `Config` until [`server::serve_internal`](crate::server::serve_internal) spawns the task.
/// Cloneable so [`Config`](crate::common::config::Config) can stay `Clone` (every inner field is
/// cheap to clone — the secrets resolver is `Arc`, the credential is
/// reference-counted strings, etc.).
#[derive(Clone)]
pub struct VtaRefresher {
    pub service_config: VtaServiceConfig,
    pub secrets: MediatorSecrets,
    pub cache_ttl_secs: u64,
    pub secrets_resolver: Arc<ThreadedSecretsResolver>,
    pub interval: Duration,
    /// This mediator's own DID. Compared against the mediators the VTA
    /// advertises for TSP and DIDComm each tick to detect the self-mediated topology — see
    /// `Self::tick_config`.
    pub mediator_did: String,
    /// With a VTA that advertises both DIDComm and TSP through this mediator,
    /// whether the loopback refresh uses TSP (`[secrets]
    /// vta_loopback_transport`). TSP by default: it seals to the VTA's
    /// published key, the hybrid ML-KEM one when there is one.
    pub loopback_prefers_tsp: bool,
    /// Whether the mediator booted from the cached bundle rather than a
    /// fresh fetch: if so the first refresh runs 15 seconds after start, and
    /// until one installs fresh keys at most 5 minutes apart.
    pub booted_from_cache: bool,
}

impl VtaRefresher {
    pub fn new(
        service_config: VtaServiceConfig,
        secrets: MediatorSecrets,
        cache_ttl_secs: u64,
        secrets_resolver: Arc<ThreadedSecretsResolver>,
    ) -> Self {
        let interval = interval_for_ttl(cache_ttl_secs);
        Self {
            service_config,
            secrets,
            cache_ttl_secs,
            secrets_resolver,
            interval,
            // Empty = "unknown", which disables the self-mediation probe and
            // leaves the configured transport untouched. Set it with
            // [`Self::with_mediator_did`]; `new` keeps its original signature so
            // this stays a non-breaking addition.
            mediator_did: String::new(),
            loopback_prefers_tsp: true,
            booted_from_cache: false,
        }
    }

    /// Record that the mediator booted from the cached bundle (see
    /// [`Self::booted_from_cache`]).
    pub fn with_booted_from_cache(mut self, booted_from_cache: bool) -> Self {
        self.booted_from_cache = booted_from_cache;
        self
    }

    /// Whether the loopback refresh prefers TSP (the default) when the VTA
    /// offers both DIDComm and TSP through this mediator.
    pub fn with_loopback_prefers_tsp(mut self, prefers_tsp: bool) -> Self {
        self.loopback_prefers_tsp = prefers_tsp;
        self
    }

    /// Tell the refresher this mediator's own DID, enabling the self-mediation
    /// check in `Self::tick_config`. Without it, refresh ticks use the
    /// configured transport preference unchanged.
    pub fn with_mediator_did(mut self, mediator_did: String) -> Self {
        self.mediator_did = mediator_did;
        self
    }

    /// Pick the transports for one refresh tick.
    ///
    /// The listener is up by now, so TSP or DIDComm to ourselves would connect,
    /// and that is the problem. Each tick would open a *client* websocket,
    /// authenticated as the mediator's admin DID, back into this same mediator.
    /// The mediator allows one socket per DID, so every such session competes
    /// for the admin DID's slot with any other session that outlived its owner;
    /// the result is an eviction duel that saturates the server with
    /// connect/close churn.
    ///
    /// So the transports that name us are left out, and the mediator never
    /// dials itself: what remains is another mediator the VTA names, if any,
    /// and REST. (A VTA that is a local account here was already asked through
    /// the store, see [`Self::loopback_tick`].) When the VTA's DID does not
    /// resolve, only REST is left: the SDK resolves it again when it dials, and
    /// that could lead back here. The next tick checks again.
    pub(crate) async fn tick_config(&self) -> Cow<'_, VtaServiceConfig> {
        if self.mediator_did.is_empty() {
            return Cow::Borrowed(&self.service_config);
        }

        let vta_did = &self.service_config.auth.credential.vta_did;
        let routes = match VtaRoutes::resolve(vta_did, &self.mediator_did).await {
            Ok(routes) if routes.any_through_us() => {
                debug!(
                    mediator_did = %self.mediator_did,
                    ?routes,
                    "VTA is self-mediated; refreshing without the transports to ourselves"
                );
                routes
            }
            Ok(_) => return Cow::Borrowed(&self.service_config),
            Err(e) => {
                warn!(
                    "The VTA's mediators are unknown ({e}); this refresh uses REST only, as \
                     one of them could be this mediator"
                );
                VtaRoutes::UNKNOWN
            }
        };
        let mut config = self.service_config.clone();
        config.context.transport_preference =
            routes.avoiding_ourselves(config.context.transport_preference);
        Cow::Owned(config)
    }

    /// Run the refresh loop until `shutdown_token` is cancelled, without the
    /// loopback refresh: a self-mediated VTA is refreshed over REST, or through
    /// another mediator it names.
    pub async fn run(self, shutdown_token: CancellationToken) {
        self.run_inner(shutdown_token, None).await
    }

    /// [`Self::run`] with the running mediator's state, which enables the
    /// loopback refresh (`tasks::vta_loopback`): when the VTA is a local account
    /// routed through this mediator, the request is placed in its queue and the
    /// reply read from the credential's queue, with no socket and no REST.
    pub(crate) async fn run_with_state(
        self,
        shutdown_token: CancellationToken,
        state: crate::SharedData,
    ) {
        self.run_inner(shutdown_token, Some(state)).await
    }

    /// The loopback refresh for this tick: `None` when it does not apply, and
    /// the tick takes the ordinary path.
    async fn loopback_tick(
        &self,
        state: &crate::SharedData,
    ) -> Option<Result<(vta_sdk::did_secrets::DidSecretsBundle, &'static str), String>> {
        use crate::tasks::vta_loopback::{
            Loopback, LoopbackError, REPLY_TIMEOUT, StoreMailbox, choose_transports,
        };
        if self.mediator_did.is_empty() {
            return None;
        }
        let credential = &self.service_config.auth.credential;
        let document = match state.did_resolver.resolve(&credential.vta_did).await {
            Ok(r) => r.doc,
            Err(e) => {
                debug!("VTA loopback: the VTA DID did not resolve ({e}); ordinary refresh");
                return None;
            }
        };
        let transports =
            choose_transports(&document, &self.mediator_did, self.loopback_prefers_tsp);
        if transports.is_empty() {
            return None;
        }
        let loopback = Loopback {
            mailbox: &StoreMailbox { state },
            did_resolver: &state.did_resolver,
            mediator_did: &self.mediator_did,
            timeout: REPLY_TIMEOUT,
        };
        match loopback
            .fetch_over(credential, &self.service_config.context.id, &transports)
            .await
        {
            Ok((bundle, via)) => Some(Ok((bundle, via.log_label()))),
            Err(LoopbackError::Unavailable(why)) => {
                warn_loopback_unavailable(&self.service_config.context.id, &why);
                None
            }
            Err(e) => Some(Err(e.to_string())),
        }
    }

    async fn run_inner(self, shutdown_token: CancellationToken, state: Option<crate::SharedData>) {
        info!(
            interval_secs = self.interval.as_secs(),
            cache_ttl_secs = self.cache_ttl_secs,
            context = %self.service_config.context.id,
            "VTA refresh task started"
        );

        let cache = MediatorSecretCache::new(self.secrets.clone(), self.cache_ttl_secs);
        // Whether fresh keys from the VTA are installed: not yet after a boot
        // from the cache.
        let mut fresh = !self.booted_from_cache;
        let mut first = true;

        loop {
            let wait = next_wait(self.interval, first, fresh);
            first = false;
            tokio::select! {
                _ = shutdown_token.cancelled() => {
                    info!("VTA refresh task shutting down");
                    return;
                }
                _ = tokio::time::sleep(wait) => {}
            }

            let started = Instant::now();
            if let Some(state) = &state
                && let Some(outcome) = self.loopback_tick(state).await
            {
                metrics::histogram!(names::VTA_REFRESH_DURATION_SECONDS)
                    .record(started.elapsed().as_secs_f64());
                fresh |= self.finish_loopback(&cache, outcome, state).await;
                continue;
            }
            let tick_config = self.tick_config().await;
            let outcome = integration::startup_with_reason(&tick_config, &cache).await;
            metrics::histogram!(names::VTA_REFRESH_DURATION_SECONDS)
                .record(started.elapsed().as_secs_f64());

            fresh |= self.finish_ordinary(outcome, state.as_ref()).await;
        }
    }

    /// Record an ordinary refresh's outcome: install fresh keys, or say why
    /// there are none and keep running on those already installed. That covers
    /// every error, a context with another DID ([`VtaIntegrationError::OtherDid`])
    /// included. Returns whether fresh keys were installed.
    ///
    /// [`VtaIntegrationError::OtherDid`]: integration::VtaIntegrationError::OtherDid
    async fn finish_ordinary(
        &self,
        outcome: Result<
            (integration::StartupResult, Option<FallbackReason>),
            integration::VtaIntegrationError,
        >,
        state: Option<&crate::SharedData>,
    ) -> bool {
        match outcome {
            Ok((result, fallback)) => match result.source {
                SecretSource::Vta => {
                    metrics::counter!(names::VTA_REFRESH_TOTAL, "result" => "vta").increment(1);
                    if let Ok(since_epoch) = SystemTime::now().duration_since(UNIX_EPOCH) {
                        metrics::gauge!(names::VTA_LAST_SUCCESS_TIMESTAMP_SECONDS)
                            .set(since_epoch.as_secs_f64());
                    }
                    let via = result
                        .client
                        .as_ref()
                        .map_or("http", |c| via_label(c.trust_task_transport()));
                    return self.install(&result.bundle, via, state).await;
                }
                SecretSource::Cache => {
                    // Refresh fell back to cache. The cache write didn't
                    // re-fetch fresh material; runtime secrets are
                    // unchanged either way. But *why* it fell back
                    // decides the severity: an authorization denial is
                    // an operator problem that won't self-heal, whereas
                    // transient unreachability clears on the next tick.
                    match fallback {
                        Some(FallbackReason::AuthDenied) => {
                            metrics::counter!(names::VTA_REFRESH_TOTAL, "result" => "forbidden")
                                .increment(1);
                            // Not "unreachable" — the VTA answered and
                            // *rejected* us. A fresh re-auth happens every
                            // cycle, so this is a standing authorization
                            // problem (e.g. an expired ACL entry for the
                            // mediator's operating DID), not a stale token.
                            warn!(
                                event = "vta.refresh",
                                outcome = "failed",
                                context = %self.service_config.context.id,
                                "VTA refused the mediator's credential (401/403); \
                                 running on cached secrets. Runtime keys are unchanged, \
                                 but this will keep failing until the mediator's \
                                 authorization is restored on the VTA (check the ACL / \
                                 access policy for its operating DID)."
                            );
                        }
                        _ => {
                            metrics::counter!(names::VTA_REFRESH_TOTAL, "result" => "cache")
                                .increment(1);
                            // Unreachable / timeout — log at debug; operators
                            // only care if it persists, in which case the
                            // boot-time degraded-mode warning suffices.
                            debug!("VTA refresh: VTA unreachable, runtime secrets unchanged");
                        }
                    }
                }
            },
            Err(err) => {
                metrics::counter!(names::VTA_REFRESH_TOTAL, "result" => "error").increment(1);
                log_refresh_failed(&self.service_config.context.id, &err);
            }
        }
        false
    }

    /// Install a freshly fetched bundle's secrets into the runtime resolver,
    /// and log the refresh's one INFO line (or, if they cannot be installed,
    /// its failure). The keys must first match this mediator's DID document
    /// (`key_binding`); keys that do not, or that cannot be checked, are not
    /// installed and the mediator keeps the keys it has. Returns whether the
    /// keys were installed.
    async fn install(
        &self,
        bundle: &vta_sdk::did_secrets::DidSecretsBundle,
        via: &'static str,
        state: Option<&crate::SharedData>,
    ) -> bool {
        let context = &self.service_config.context.id;
        let converted = match convert_secrets(&bundle.secrets) {
            Ok(converted) => converted,
            Err(err) => {
                log_refresh_failed(context, &format!("failed to install secrets: {err}"));
                return false;
            }
        };
        let check = |document: Result<&affinidi_did_common::Document, String>| {
            key_binding::verify_bundle_on_refresh(
                &self.mediator_did,
                &bundle.did,
                document,
                &converted,
            )
        };
        let verdict = match state {
            Some(state) => {
                let resolved = state.did_resolver.resolve(&self.mediator_did).await;
                let cache_hit = resolved.as_ref().is_ok_and(|r| r.cache_hit);
                let verdict = check(resolved.as_ref().map(|r| &r.doc).map_err(|e| e.to_string()));
                // A cached copy of our own document can predate the key change
                // that this bundle carries (a key replaced under the same id):
                // check once more against a fresh copy before refusing. A
                // self-hosted document is the one served, so never stale.
                if verdict.is_err() && cache_hit && state.config.mediator_did_document.is_none() {
                    state.did_resolver.remove(&self.mediator_did).await;
                    let fresh = state.did_resolver.resolve(&self.mediator_did).await;
                    check(fresh.as_ref().map(|r| &r.doc).map_err(|e| e.to_string()))
                } else {
                    verdict
                }
            }
            None => check(Err(
                "no DID resolver is available to this refresh".to_string()
            )),
        };
        if let Err(why) = verdict {
            metrics::counter!(names::VTA_REFRESH_TOTAL, "result" => "rejected").increment(1);
            error!(
                event = "vta.refresh",
                outcome = "rejected",
                %context,
                reason = %why,
                "VTA refresh: the fetched keys were not installed; runtime secrets unchanged"
            );
            return false;
        }
        self.secrets_resolver.insert_vec(&converted).await;
        // The TSP (and DIDComm v1) identities hold copies of the keys they
        // were derived from: derive them again, so a key this bundle added is
        // used for the next message rather than only after a restart.
        if let Some(state) = state {
            state.reload_own_identities().await;
        }
        log_refresh_ok(context, via, converted.len());
        true
    }
}

impl VtaRefresher {
    /// Record a loopback refresh's outcome as the ordinary path records its
    /// own: cache and install a fresh bundle, or count a failure and keep
    /// running on the secrets already installed.
    async fn finish_loopback(
        &self,
        cache: &MediatorSecretCache,
        outcome: Result<(vta_sdk::did_secrets::DidSecretsBundle, &'static str), String>,
        state: &crate::SharedData,
    ) -> bool {
        use vta_sdk::integration::SecretCache;
        match outcome {
            Ok((bundle, via)) => {
                metrics::counter!(names::VTA_REFRESH_TOTAL, "result" => "vta").increment(1);
                if let Ok(since_epoch) = SystemTime::now().duration_since(UNIX_EPOCH) {
                    metrics::gauge!(names::VTA_LAST_SUCCESS_TIMESTAMP_SECONDS)
                        .set(since_epoch.as_secs_f64());
                }
                // Cache only a bundle that passed the check and was installed.
                let installed = self.install(&bundle, via, Some(state)).await;
                if installed && let Err(err) = cache.store(&bundle.into()).await {
                    warn!("VTA refresh (loopback): could not write the cache: {err}");
                }
                installed
            }
            Err(err) => {
                metrics::counter!(names::VTA_REFRESH_TOTAL, "result" => "error").increment(1);
                log_refresh_failed(&self.service_config.context.id, &err);
                false
            }
        }
    }
}

/// The `via` of a refresh over the ordinary path.
fn via_label(transport: vta_sdk::client::SurfaceTransport) -> &'static str {
    use vta_sdk::client::SurfaceTransport;
    match transport {
        SurfaceTransport::Tsp => "tsp",
        SurfaceTransport::Didcomm => "didcomm",
        _ => "http",
    }
}

/// The one INFO line of a completed refresh: the transport it came over and
/// how many secrets it installed. Names no DID, key id or secret.
fn log_refresh_ok(context: &str, via: &'static str, secrets: usize) {
    info!(
        event = "vta.refresh",
        outcome = "ok",
        via,
        secrets,
        %context,
        "VTA refresh completed; runtime secrets updated"
    );
}

/// A refresh that failed; the mediator keeps running on the secrets it has.
fn log_refresh_failed(context: &str, error: &dyn std::fmt::Display) {
    warn!(
        event = "vta.refresh",
        outcome = "failed",
        %context,
        %error,
        "VTA refresh failed; will retry on next interval"
    );
}

/// Say why the loopback refresh did not apply to a VTA that routes through
/// this mediator. The ordinary path that runs next has to reach the VTA some
/// other way — REST, which a self-mediated VTA usually has no URL for and
/// refuses for its secrets — so its own message ("VTA URL not found", a
/// fallback to the cached bundle) names the symptom, not the cause. `why`
/// carries the reason and its fix.
fn warn_loopback_unavailable(context: &str, why: &str) {
    warn!(
        %context,
        "The VTA is self-mediated through this mediator, but the loopback refresh does not \
         apply: {why}. Falling back to the ordinary refresh, which cannot normally reach a \
         self-mediated VTA; runtime secrets stay as they are until this is fixed."
    );
}

/// Convert vta-sdk's secret records into resolver-shaped [`Secret`]s, the
/// way boot does: through [`OperatingSecret`], so the TSP MLKEM768-X25519
/// key is loaded from its seed by its key type rather than decoded as a
/// multicodec key it is not. A build without `post-quantum` skips that key,
/// as boot does, rather than failing the whole refresh. A DID update key is
/// left out ([`is_did_update_key`]).
fn convert_secrets(entries: &[vta_sdk::did_secrets::SecretEntry]) -> Result<Vec<Secret>, String> {
    let mut converted = Vec::with_capacity(entries.len());
    for entry in entries.iter().filter(|e| !is_did_update_key(e)) {
        let decoded = OperatingSecret::from_vta_entry(entry).and_then(|op| op.to_secret());
        match decoded {
            Ok(Some(secret)) => converted.push(secret),
            Ok(None) => {}
            Err(e) => {
                return Err(format!(
                    "could not decode VTA operating secret '{}': {e}",
                    entry.key_id
                ));
            }
        }
    }
    Ok(converted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A VTA before the fix sends its `did:webvh`'s pre-rotated key along.
    #[test]
    fn a_did_update_key_is_not_installed() {
        let secret = Secret::generate_ed25519(None, None);
        let entry = |fragment: &str| vta_sdk::did_secrets::SecretEntry {
            key_id: format!("did:webvh:QmScid:mediator.example:med#{fragment}"),
            key_type: vta_sdk::keys::KeyType::Ed25519,
            private_key_multibase: secret.get_private_keymultibase().unwrap(),
        };
        let installed = convert_secrets(&[entry("key-0"), entry("pre-rotation-0")]).unwrap();
        let ids: Vec<&str> = installed.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["did:webvh:QmScid:mediator.example:med#key-0"]);
    }

    /// The refresh loads a bundle carrying the TSP MLKEM768-X25519 key, as
    /// boot does. It used to decode every entry by its multibase prefix, so a
    /// DID raised to `hybrid` broke every refresh ("could not decode VTA
    /// operating secret"), and the mediator kept its old keys while peers
    /// sealed TSP to the new one ("authentication tag mismatch").
    #[cfg(feature = "post-quantum")]
    #[test]
    fn a_refresh_loads_the_tsp_hybrid_key_from_its_seed() {
        use vta_sdk::{did_secrets::SecretEntry, keys::KeyType};
        let ed25519 = Secret::generate_ed25519(Some("did:example:m#key-0"), Some(&[7; 32]));
        let entries = [
            SecretEntry {
                key_id: "did:example:m#key-0".into(),
                key_type: KeyType::Ed25519,
                private_key_multibase: ed25519.get_private_keymultibase().unwrap(),
            },
            SecretEntry {
                key_id: "did:example:m#tsp".into(),
                key_type: KeyType::MlKem768X25519,
                private_key_multibase: format!(
                    "u{}",
                    base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        [3u8; 32]
                    )
                ),
            },
        ];
        let converted = convert_secrets(&entries).expect("a hybrid bundle loads on refresh");
        assert_eq!(converted.len(), 2);
        let tsp = converted
            .iter()
            .find(|s| s.id == "did:example:m#tsp")
            .unwrap();
        let expected =
            Secret::from_mlkem768_x25519_seed(Some("did:example:m#tsp"), &[3; 32]).unwrap();
        assert_eq!(tsp.get_key_type(), expected.get_key_type());
        assert_eq!(tsp.get_public_bytes(), expected.get_public_bytes());

        // A seed that is not base64url over 32 bytes is still refused, naming the key.
        let mut bad = entries[1].clone();
        bad.private_key_multibase = "u".into();
        let err = convert_secrets(&[bad]).unwrap_err();
        assert!(err.contains("did:example:m#tsp"), "{err}");
    }

    /// A self-mediated VTA the loopback cannot serve is reported at WARN with
    /// the reason and its fix, not only at DEBUG.
    #[test]
    fn an_unavailable_loopback_is_warned_with_its_reason() {
        use std::sync::{Arc, Mutex};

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

        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let why = "the VTA credential (did:web:example) is not a did:key; re-provision the \
                   mediator with a did:key VTA credential";
        tracing::subscriber::with_default(subscriber, || {
            warn_loopback_unavailable("mediator", why);
        });

        let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("WARN"), "{logs}");
        assert!(logs.contains("self-mediated"), "{logs}");
        assert!(
            logs.contains(why),
            "the reason and its fix are logged: {logs}"
        );
    }

    /// Everything logged at INFO and above while `f` runs.
    fn captured(f: impl FnOnce()) -> String {
        use std::sync::{Arc, Mutex};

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

        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        String::from_utf8(capture.0.lock().unwrap().clone()).unwrap()
    }

    /// A completed refresh logs one INFO line saying how it came and how
    /// many secrets it installed; a failed one carries the same event on its
    /// WARN.
    #[test]
    fn a_refresh_logs_its_outcome() {
        let ok = captured(|| log_refresh_ok("mediator", "tsp", 3));
        assert_eq!(ok.lines().count(), 1, "{ok}");
        assert!(ok.contains(" INFO "), "{ok}");
        for field in [
            r#"event="vta.refresh""#,
            r#"outcome="ok""#,
            r#"via="tsp""#,
            "secrets=3",
        ] {
            assert!(ok.contains(field), "{field} in {ok}");
        }
        assert!(!ok.contains("did:"), "no DID: {ok}");

        let failed = captured(|| log_refresh_failed("mediator", &"VTA loopback failed: timeout"));
        assert!(failed.contains(" WARN "), "{failed}");
        for field in [r#"event="vta.refresh""#, r#"outcome="failed""#, "timeout"] {
            assert!(failed.contains(field), "{field} in {failed}");
        }
    }

    /// A VTA context that has another DID by now: the refresh warns, and the
    /// mediator keeps its keys and its cache.
    #[test]
    fn a_context_with_another_did_leaves_the_keys_in_use() {
        use affinidi_messaging_mediator_common::{AdminCredential, secrets::backends::MemoryStore};
        use vta_sdk::integration::{KeyRelease, VtaIntegrationError};

        const KEY: &str = "did:example:mediator#key-0";
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (refresher, cached) = runtime.block_on(async {
            let secrets = MediatorSecrets::new(Arc::new(MemoryStore::new("memory")));
            secrets
                .store_admin_credential(&AdminCredential {
                    did: "did:key:z6MkAdmin".into(),
                    private_key_multibase: "z3u2Admin".into(),
                    vta_did: Some("did:example:vta".into()),
                    vta_url: None,
                    context: "mediator".into(),
                })
                .await
                .unwrap();
            let cached = serde_json::json!({"did": "did:example:mediator", "secrets": []});
            secrets
                .store_vta_cached_bundle(cached.clone(), 3_600)
                .await
                .unwrap();
            let (resolver, _task) = ThreadedSecretsResolver::new(None).await;
            resolver
                .insert(Secret::generate_ed25519(Some(KEY), None))
                .await;
            let (did, private_key_multibase, _) = vta_sdk::did_key::generate_did_key().unwrap();
            let config = VtaServiceConfig::new(
                vta_sdk::credentials::CredentialBundle {
                    did,
                    private_key_multibase,
                    vta_did: "did:example:vta".into(),
                    vta_url: None,
                },
                "mediator",
                KeyRelease::UnsealedForSelfServedDid,
            );
            let refresher = VtaRefresher::new(config, secrets, 3_600, Arc::new(resolver))
                .with_mediator_did("did:example:mediator".into());
            (refresher, cached)
        });

        let logs = captured(|| {
            let fresh = runtime.block_on(refresher.finish_ordinary(
                Err(VtaIntegrationError::OtherDid {
                    context: "mediator".into(),
                    context_did: "did:example:other".into(),
                    expected_did: "did:example:mediator".into(),
                }),
                None,
            ));
            assert!(!fresh, "no fresh keys were installed");
        });
        assert!(logs.contains(" WARN "), "{logs}");
        assert!(logs.contains("did:example:other"), "{logs}");

        runtime.block_on(async {
            assert!(refresher.secrets_resolver.get_secret(KEY).await.is_some());
            let entry = refresher.secrets.load_vta_cached_bundle().await.unwrap();
            assert_eq!(entry.unwrap().bundle, cached);
        });
    }

    #[test]
    fn the_ordinary_path_names_its_transport() {
        use vta_sdk::client::SurfaceTransport;
        assert_eq!(via_label(SurfaceTransport::Tsp), "tsp");
        assert_eq!(via_label(SurfaceTransport::Didcomm), "didcomm");
        assert_eq!(via_label(SurfaceTransport::Rest), "http");
    }

    #[test]
    fn a_cached_boot_refreshes_soon_then_retries_until_fresh() {
        let hour = Duration::from_secs(MAX_INTERVAL_SECS);
        // Booted from the cache: first fetch within seconds, not an hour.
        assert_eq!(next_wait(hour, true, false), CACHED_BOOT_FIRST_TICK);
        // Still on cached keys: retry every few minutes.
        assert_eq!(next_wait(hour, false, false), CACHED_BOOT_RETRY);
        // Fresh keys installed (or a fresh boot): the ordinary interval.
        assert_eq!(next_wait(hour, true, true), hour);
        assert_eq!(next_wait(hour, false, true), hour);
        // Never longer than the interval itself.
        let short = Duration::from_secs(5);
        assert_eq!(next_wait(short, false, false), short);
    }

    #[test]
    fn interval_clamping() {
        // 30 days / 4 = 7.5 days → clamped to MAX (1h)
        assert_eq!(
            interval_for_ttl(30 * 86_400),
            Duration::from_secs(MAX_INTERVAL_SECS)
        );
        // 1 hour / 4 = 15 min — between bounds
        assert_eq!(interval_for_ttl(3600), Duration::from_secs(15 * 60));
        // 1 minute / 4 = 15s → clamped to MIN (5min)
        assert_eq!(interval_for_ttl(60), Duration::from_secs(MIN_INTERVAL_SECS));
        // 0 → DEFAULT
        assert_eq!(
            interval_for_ttl(0),
            Duration::from_secs(DEFAULT_INTERVAL_SECS)
        );
    }
}
