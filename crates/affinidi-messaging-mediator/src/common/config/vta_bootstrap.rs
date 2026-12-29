//! VTA boot-time integration with circular-dependency awareness.
//!
//! A VTA's `TSPTransport` and `DIDCommMessaging` services each name the
//! mediator it is reached through. When one of them names this very mediator,
//! the default `integration::startup` flow dials *us* before we listen, which
//! only happens after the VTA bootstrap completes. The call cannot succeed: at
//! best the boot is slower by its timeout, and with a cache past its TTL the
//! mediator does not start at all.
//!
//! This module wraps `integration::startup` with a probe that finds the
//! transports that lead back here ([`VtaRoutes`]) and leaves them out. When no
//! other mediator leads to the VTA, it boots from the cached bundle.
//! When the VTA's DID does not resolve, no mediator is used for that boot.
//! Only a mediator that finds its own DID neither in the cache nor in
//! `mediator.toml` boots without this check.
//!
//! Companion: [`vta_refresh`](crate::tasks::vta_refresh) runs a periodic
//! background refresh post-listener so a circular bootstrap converges
//! to a fresh cache once the mediator is live.

use crate::common::config::vta_cache::MediatorSecretCache;
use crate::common::vta_routes::VtaRoutes;
use affinidi_messaging_mediator_common::VtaCacheRead;
use tracing::{debug, error, info, warn};
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::error::VtaError;
use vta_sdk::integration::{
    self, SecretCache, SecretSource, StartupResult, VtaIntegrationError, VtaServiceConfig,
};

/// Outcome of a circular-dependency probe.
pub(crate) enum CircularProbe {
    /// The VTA names our DID for TSP, DIDComm or both:
    /// that transport would route through us, who are not listening yet.
    Circular {
        mediator_did: String,
        routes: VtaRoutes,
    },
    /// Confirmed not circular: none of the VTA's services names us.
    NotCircular,
    /// The VTA's DID did not resolve, for this reason, so it may name us.
    Unresolved(String),
    /// Nothing to compare with: neither the cache nor `mediator.toml` names
    /// our DID. Caller should use the default boot path.
    Unknown,
}

/// Probe the configured VTA for a circular dependency on this mediator.
///
/// Takes our DID from the cached bundle (written on every successful boot),
/// or else from `mediator.toml`, and compares it to the mediators the VTA's
/// `TSPTransport` and `DIDCommMessaging` services name.
pub(crate) async fn probe_circular_dependency(
    vta_did: &str,
    cache: &MediatorSecretCache,
    configured_did: Option<&str>,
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
        VtaCacheRead::Absent => None,
    };
    let Some(own_did) = cached_did.or_else(|| configured_did.map(str::to_owned)) else {
        debug!("Circular probe: our own DID is neither cached nor configured, can't compare");
        return CircularProbe::Unknown;
    };

    match VtaRoutes::resolve(vta_did, &own_did).await {
        Ok(routes) if routes.any_through_us() => CircularProbe::Circular {
            mediator_did: own_did,
            routes,
        },
        Ok(routes) => {
            debug!(
                mediator_did = %own_did,
                ?routes,
                "Circular probe: none of the VTA's transports leads through us"
            );
            CircularProbe::NotCircular
        }
        Err(e) => CircularProbe::Unresolved(e),
    }
}

/// Run VTA boot integration, transparently handling circular
/// topology.
///
/// Behavioural matrix:
///
/// | Probe result                      | Cache   | Action                                             |
/// |-----------------------------------|---------|----------------------------------------------------|
/// | Circular, no other mediator       | Fresh   | Skip live fetch, boot from cache                   |
/// | Circular, no other mediator       | Expired | REST; if that fails, boot from the expired entry   |
/// | Circular, no other mediator       | Missing | REST only                                          |
/// | Circular, another mediator too    | (any)   | Live fetch without the looping transport; if the VTA does not answer, the cached entry, expired or not |
/// | Unresolved (the VTA's DID)        | (any)   | REST; if that fails, the cached entry while fresh  |
/// | NotCircular                       | (any)   | Default `Auto` startup                             |
/// | Unknown (our own DID)             | (any)   | Default `Auto` startup (probe must never block boot) |
///
/// `configured_did` is `mediator_did` from `mediator.toml`, our DID when the
/// cache does not hold one.
pub(crate) async fn bootstrap_vta(
    service_config: &VtaServiceConfig,
    cache: &MediatorSecretCache,
    configured_did: Option<&str>,
) -> Result<StartupResult, VtaIntegrationError> {
    let vta_did = &service_config.auth.credential.vta_did;
    let probe = probe_circular_dependency(vta_did, cache, configured_did).await;

    match probe {
        CircularProbe::Circular {
            mediator_did,
            routes,
        } => {
            // Unless another mediator leads to the VTA, try the cached bundle
            // first — when fresh, skip the VTA round-trip entirely. The
            // post-listener refresh task re-fetches once the listener is up.
            match cache.load().await {
                _ if routes.any_through_another() => info!(
                    mediator_did = %mediator_did,
                    vta_did = %vta_did,
                    ?routes,
                    "VTA self-mediated on one transport. Fetching without it: the VTA \
                     is reached through another mediator as well."
                ),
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
                         Forcing REST transport for this boot: TSP or DIDComm to \
                         ourselves cannot succeed before we listen. The periodic \
                         refresh task will warm the cache once the listener is up."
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

            // Try what is left without the (futile) transports to ourselves:
            // another mediator, and REST, which a VTA that still releases keys
            // over it answers.
            let mut cfg = service_config.clone();
            cfg.context.transport_preference =
                routes.avoiding_ourselves(cfg.context.transport_preference);
            let fetched = integration::startup(&cfg, cache).await;
            settle(fetched, routes, &mediator_did, vta_did, cache).await
        }
        CircularProbe::Unresolved(error) => {
            // The SDK resolves the DID again when it dials. If that succeeds,
            // it could lead back here, so no mediator is used for this boot.
            warn!(
                vta_did = %vta_did,
                error = %error,
                "The VTA's DID did not resolve, so its mediators are unknown. Not using \
                 one for this boot: it could be this mediator. Only REST is left, which \
                 needs a VTA URL."
            );
            let mut cfg = service_config.clone();
            cfg.context.transport_preference =
                VtaRoutes::UNKNOWN.avoiding_ourselves(cfg.context.transport_preference);
            integration::startup(&cfg, cache).await
        }
        CircularProbe::NotCircular | CircularProbe::Unknown => {
            integration::startup(service_config, cache).await
        }
    }
}

/// The outcome of a boot whose VTA is reached through this mediator on some
/// transport: `fetched`, or the cache's expired entry in its place when nothing
/// better can be had.
pub(crate) async fn settle(
    fetched: Result<StartupResult, VtaIntegrationError>,
    routes: VtaRoutes,
    mediator_did: &str,
    vta_did: &str,
    cache: &MediatorSecretCache,
) -> Result<StartupResult, VtaIntegrationError> {
    let Err(error) = &fetched else {
        return fetched;
    };
    // An answer that came through another mediator is the VTA's own: a
    // refusal there may mean that this mediator lost its access, and an
    // expired entry must not get around it.
    if routes.any_through_another() && !went_unanswered(error) {
        return fetched;
    }
    // A current VTA refuses key export over REST (it releases a
    // private key only end to end), no other mediator got us to it, this
    // mediator is not up, and the cache is past its TTL. Nothing else
    // can work in this topology, so an expired entry whose HMAC
    // verifies is better than not starting at all (#438).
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

/// Whether the VTA gave no answer of its own, so that a cached entry may stand
/// in for one. Anything not known to be a lost message counts as an answer.
fn went_unanswered(error: &VtaIntegrationError) -> bool {
    let VtaIntegrationError::Vta(error) = error else {
        return false;
    };
    error.is_network()
        || matches!(
            error,
            VtaError::TspTransport(_)
                | VtaError::DidcommTransport(_)
                | VtaError::DeliveryRefused { .. }
                | VtaError::RepliesNotArriving { .. }
                | VtaError::UnsupportedTransport(_)
                // The transports before the last one went unanswered; the last
                // is REST, which refuses to release keys whoever asks.
                | VtaError::NotReached { .. }
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::protocol::matching::Protocol;

    #[test]
    fn a_refusal_is_an_answer_and_a_lost_message_is_not() {
        for error in [
            VtaError::Auth("no".into()),
            VtaError::Forbidden("no".into()),
            VtaError::SubjectRevoked("no".into()),
            VtaError::NotFound("no such context".into()),
        ] {
            let error = VtaIntegrationError::Vta(error);
            assert!(!went_unanswered(&error), "{error}");
        }
        assert!(!went_unanswered(&VtaIntegrationError::EmptySecretsBundle(
            "mediator".into()
        )));
        for error in [
            VtaError::TspTransport("lost".into()),
            VtaError::DidcommTransport("lost".into()),
            VtaError::NotReached {
                attempts: vec![
                    (Protocol::Didcomm, VtaError::DidcommTransport("lost".into())),
                    (Protocol::Rest, VtaError::Forbidden("not over REST".into())),
                ],
            },
        ] {
            let error = VtaIntegrationError::Vta(error);
            assert!(went_unanswered(&error), "{error}");
        }
    }
}
