//! VTA boot-time integration with circular-dependency awareness.
//!
//! When the mediator's VTA configuration points at a VTA whose own
//! `DIDCommMessaging` service routes through this very mediator, the
//! default `integration::startup` flow can deadlock: the SDK auto-
//! resolves the VTA's mediator DID, attempts DIDComm to it, and waits
//! for *us* to start listening — which only happens after VTA bootstrap
//! completes. The eventual REST fallback works, but only after a
//! lengthy DIDComm timeout.
//!
//! This module wraps `integration::startup` with a pre-probe that
//! detects the circular topology and short-circuits to the cached
//! bundle (when available) or forces REST-only transport (when not).
//! Probe failures degrade silently to the default `Auto` behaviour —
//! a probe must never be the reason the mediator can't start.
//!
//! Companion: [`vta_refresh`](crate::tasks::vta_refresh) runs a periodic
//! background refresh post-listener so a circular bootstrap converges
//! to a fresh cache once the mediator is live.

use crate::common::config::vta_cache::MediatorSecretCache;
use affinidi_messaging_mediator_common::VtaCacheRead;
use tracing::{debug, error, info, warn};
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::integration::{
    self, SecretCache, SecretSource, StartupResult, TransportPreference, VtaIntegrationError,
    VtaServiceConfig,
};

/// Outcome of a circular-dependency probe.
pub(crate) enum CircularProbe {
    /// The VTA's mediator DID matches our cached mediator DID — DIDComm
    /// to the VTA would route through us, deadlocking the boot.
    Circular { mediator_did: String },
    /// Confirmed not circular: VTA resolved to a different mediator (or
    /// no DIDComm mediator at all).
    NotCircular,
    /// Couldn't tell. No cached DID to compare, or VTA DID resolution
    /// failed. Caller should use the default boot path.
    Unknown,
}

/// Probe the configured VTA for a circular dependency on this mediator.
///
/// Reads the cached mediator DID (written on every successful boot)
/// and compares to the DID found in the VTA's `DIDCommMessaging`
/// service entries. The probe is best-effort — any failure returns
/// `Unknown` so the caller falls back to the default `Auto` flow.
pub(crate) async fn probe_circular_dependency(
    vta_did: &str,
    cache: &MediatorSecretCache,
) -> CircularProbe {
    // The DID is read from an expired entry too: an expired cache is exactly
    // when a self-mediated mediator most needs to know it is self-mediated
    // (#438). The entry has passed HMAC verification either way.
    let cached_did = match cache.read().await {
        VtaCacheRead::Fresh(cached) | VtaCacheRead::Expired(cached) => cached
            .bundle
            .get("did")
            .and_then(|v| v.as_str())
            .map(str::to_owned),
        VtaCacheRead::Absent => {
            debug!("Circular probe: no cached bundle, can't compare");
            return CircularProbe::Unknown;
        }
    };

    let Some(cached_did) = cached_did else {
        debug!("Circular probe: cached bundle has no DID field");
        return CircularProbe::Unknown;
    };

    match vta_sdk::session::resolve_mediator_did(vta_did).await {
        Ok(Some(vta_mediator_did)) => {
            if vta_mediator_did == cached_did {
                CircularProbe::Circular {
                    mediator_did: cached_did,
                }
            } else {
                debug!(
                    cached_mediator = %cached_did,
                    vta_mediator = %vta_mediator_did,
                    "Circular probe: VTA's mediator differs from ours"
                );
                CircularProbe::NotCircular
            }
        }
        Ok(None) => {
            debug!("Circular probe: VTA DID has no DIDCommMessaging mediator entry");
            CircularProbe::NotCircular
        }
        Err(e) => {
            debug!("Circular probe: VTA DID resolution failed: {e}");
            CircularProbe::Unknown
        }
    }
}

/// Run VTA boot integration, transparently handling circular
/// topology.
///
/// Behavioural matrix:
///
/// | Probe result   | Cache         | Action                                                  |
/// |----------------|---------------|---------------------------------------------------------|
/// | Circular       | Fresh         | Skip live fetch — boot from cache, log circular notice  |
/// | Circular       | Expired       | `PreferRest`; if that fails, boot from the expired entry |
/// | Circular       | Missing       | Force `PreferRest`, run normal startup                  |
/// | NotCircular    | (any)         | Default `Auto` startup (current behaviour)              |
/// | Unknown        | (any)         | Default `Auto` startup (probe must never block boot)    |
pub(crate) async fn bootstrap_vta(
    service_config: &VtaServiceConfig,
    cache: &MediatorSecretCache,
) -> Result<StartupResult, VtaIntegrationError> {
    let vta_did = &service_config.auth.credential.vta_did;
    let probe = probe_circular_dependency(vta_did, cache).await;

    match probe {
        CircularProbe::Circular { mediator_did } => {
            // Try the cached bundle first — when fresh, skip the VTA
            // round-trip entirely. The post-listener refresh task re-fetches
            // once the listener is up.
            match cache.load().await {
                Ok(Some(bundle)) => {
                    info!(
                        mediator_did = %mediator_did,
                        vta_did = %vta_did,
                        secrets = bundle.secrets.len(),
                        "VTA self-mediated: routing via this mediator. \
                         Skipping initial VTA contact and booting from cache. \
                         The periodic refresh task will reach the VTA once the \
                         listener is up (through this mediator's own store when the \
                         VTA is a local account here, over TSP or DIDComm)."
                    );
                    return Ok(StartupResult {
                        did: bundle.did.clone(),
                        bundle,
                        source: SecretSource::Cache,
                        client: None,
                    });
                }
                Ok(None) => {
                    warn!(
                        mediator_did = %mediator_did,
                        "VTA self-mediated and no fresh cache available. \
                         Forcing REST transport for this boot — DIDComm to ourselves \
                         would deadlock. The periodic refresh task will warm the \
                         cache once the listener is up."
                    );
                }
                Err(e) => {
                    warn!(
                        mediator_did = %mediator_did,
                        error = %e,
                        "VTA self-mediated; cache read failed. Forcing REST transport."
                    );
                }
            }

            // No fresh cache. Try REST, skipping the (futile) DIDComm tier:
            // a VTA that still releases keys over REST answers it.
            let mut cfg = service_config.clone();
            cfg.context.transport_preference = TransportPreference::PreferRest;
            let fetched = integration::startup(&cfg, cache).await;
            if fetched.is_ok() {
                return fetched;
            }
            // A current VTA refuses key export over REST (it releases a
            // private key only end to end), DIDComm to the VTA routes through
            // this mediator, which is not up, and the cache is past its TTL.
            // Nothing else can work in this topology, so an expired entry
            // whose HMAC verifies is better than not starting at all (#438).
            match expired_bundle(cache).await {
                Some((bundle, age_secs, ttl_secs)) => {
                    error!(
                        mediator_did = %mediator_did,
                        vta_did = %vta_did,
                        age_secs,
                        ttl_secs,
                        secrets = bundle.secrets.len(),
                        "VTA self-mediated and unreachable for a fresh bundle: BOOTING FROM AN \
                         EXPIRED CACHE. The operating keys are the ones last fetched from the \
                         VTA; any rotation since then is not applied. Set `[secrets] cache_ttl \
                         = \"0\"` to stop the entry expiring, and re-run the sealed handoff \
                         (mediator-setup --force-reprovision) to refresh it."
                    );
                    Ok(StartupResult {
                        did: bundle.did.clone(),
                        bundle,
                        source: SecretSource::Cache,
                        client: None,
                    })
                }
                None => fetched,
            }
        }
        CircularProbe::NotCircular | CircularProbe::Unknown => {
            integration::startup(service_config, cache).await
        }
    }
}

/// The cache's expired entry, with its age and the TTL it was written with,
/// when it verifies and still reads as a bundle.
async fn expired_bundle(cache: &MediatorSecretCache) -> Option<(DidSecretsBundle, u64, u64)> {
    let VtaCacheRead::Expired(cached) = cache.read().await else {
        return None;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let age = cached.age_secs(now);
    let ttl = cached.ttl_secs;
    match serde_json::from_value::<DidSecretsBundle>(cached.bundle) {
        Ok(bundle) => Some((bundle, age, ttl)),
        Err(e) => {
            warn!("Could not deserialise the expired VTA bundle: {e}");
            None
        }
    }
}
