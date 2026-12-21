//! Re-resolving a sender's DID whose cached document is stale.
//!
//! The mediator resolves a sender's keys through the DID resolver cache. A
//! mutable DID (`did:webvh`, `did:web`, ...) can rotate a key at any time, and
//! until the cached document expires (`[did_resolver] cache_ttl`) the mediator
//! does not know the new key: every message or login that names it is refused.
//!
//! When the key a message names is **absent** from the cached document, the
//! cache entry is evicted and the DID resolved once more, so the new key is
//! found on the first attempt. This is bounded:
//!
//! - only a document that came from the cache, of a mutable method, is
//!   refreshed (a fresh or immutable document cannot be stale);
//! - at most one forced re-resolution per DID per [`REFRESH_COOLDOWN`];
//! - the set of DIDs in their cool-down is capped ([`MAX_TRACKED_DIDS`]); when
//!   it is full of live entries, nothing more is refreshed until one expires.
//!
//! A DIDComm envelope names its sender key (`skid`, or the JWS `kid`), so its
//! refresh runs only when that key id is missing from the document, never on a
//! bad tag or signature under a key that is present. A TSP envelope names no
//! key; see [`refresh_if_stale`].

use std::{
    collections::HashMap,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

#[cfg(feature = "didcomm")]
use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, ResolveResponse};
use tracing::{debug, info};

/// The least time between two forced re-resolutions of the same DID.
pub(crate) const REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// The most DIDs held in their cool-down at once.
const MAX_TRACKED_DIDS: usize = 10_000;

/// Which DIDs were refreshed recently, so each is refreshed at most once per
/// cool-down.
pub(crate) struct RefreshGuard {
    cooldown: Duration,
    max_tracked: usize,
    last: Mutex<HashMap<String, Instant>>,
}

impl RefreshGuard {
    pub(crate) fn new(cooldown: Duration, max_tracked: usize) -> Self {
        Self {
            cooldown,
            max_tracked,
            last: Mutex::new(HashMap::new()),
        }
    }

    /// Claim the right to refresh `did` now: `true` at most once per
    /// cool-down for a DID.
    pub(crate) fn try_claim(&self, did: &str) -> bool {
        let now = Instant::now();
        // A poisoned lock only means another thread panicked mid-update; the
        // map is still a valid map of timestamps.
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(at) = last.get(did)
            && now.duration_since(*at) < self.cooldown
        {
            return false;
        }
        if last.len() >= self.max_tracked && !last.contains_key(did) {
            last.retain(|_, at| now.duration_since(*at) < self.cooldown);
            if last.len() >= self.max_tracked {
                return false;
            }
        }
        last.insert(did.to_string(), now);
        true
    }
}

static GUARD: LazyLock<RefreshGuard> =
    LazyLock::new(|| RefreshGuard::new(REFRESH_COOLDOWN, MAX_TRACKED_DIDS));

/// Whether `response` could be stale: it came from the cache and the method's
/// documents can change.
fn may_be_stale(response: &ResolveResponse) -> bool {
    response.cache_hit && response.method.is_mutable()
}

/// Evict `did` from the cache and resolve it again, if its cool-down allows.
async fn force_refresh(
    resolver: &DIDCacheClient,
    did: &str,
    guard: &RefreshGuard,
    reason: &str,
) -> Option<ResolveResponse> {
    if !guard.try_claim(did) {
        debug!(
            did = %crate::log_events::did_log(did),
            "{reason}; not re-resolving: refreshed within the last {}s",
            guard.cooldown.as_secs()
        );
        return None;
    }
    info!(
        did = %crate::log_events::did_log(did),
        "{reason}; evicting the cached DID document and resolving it again"
    );
    resolver.remove(did).await;
    match resolver.resolve(did).await {
        Ok(response) => Some(response),
        Err(e) => {
            info!(
                did = %crate::log_events::did_log(did),
                "re-resolving the DID failed: {e}"
            );
            None
        }
    }
}

/// Resolve `did` for the key `kid`, which `has_kid` looks for in a document.
///
/// When the cached document lacks the key, the DID is re-resolved once (see
/// the module notes for the bounds) and the fresh document returned. The
/// caller reads the key from the document returned, whether or not it has it.
#[cfg(feature = "didcomm")]
pub(crate) async fn resolve_for_kid(
    resolver: &DIDCacheClient,
    did: &str,
    kid: &str,
    has_kid: impl Fn(&Document) -> bool,
) -> Option<Document> {
    resolve_for_kid_with(resolver, did, kid, has_kid, &GUARD).await
}

#[cfg(feature = "didcomm")]
async fn resolve_for_kid_with(
    resolver: &DIDCacheClient,
    did: &str,
    kid: &str,
    has_kid: impl Fn(&Document) -> bool,
    guard: &RefreshGuard,
) -> Option<Document> {
    let response = resolver.resolve(did).await.ok()?;
    if has_kid(&response.doc) || !may_be_stale(&response) {
        return Some(response.doc);
    }
    // The kid is attacker-chosen text: Debug escapes it for the log line.
    let reason = format!("sender key {kid:?} is not in the cached DID document");
    match force_refresh(resolver, did, guard, &reason).await {
        Some(fresh) => Some(fresh.doc),
        None => Some(response.doc),
    }
}

/// After a TSP message from `did` failed to verify under the cached keys,
/// re-resolve `did` once (see the module notes for the bounds). Returns `true`
/// when the document changed, so opening the message again may succeed.
///
/// A TSP envelope names no sender key id, so a stale key cannot be told apart
/// from a bad signature; this is called on a verification failure, and the
/// cool-down, not a missing kid, is what bounds it.
#[cfg(feature = "tsp")]
pub(crate) async fn refresh_if_stale(resolver: &DIDCacheClient, did: &str) -> bool {
    refresh_if_stale_with(resolver, did, &GUARD).await
}

#[cfg(feature = "tsp")]
async fn refresh_if_stale_with(resolver: &DIDCacheClient, did: &str, guard: &RefreshGuard) -> bool {
    let Ok(cached) = resolver.resolve(did).await else {
        return false;
    };
    if !may_be_stale(&cached) {
        return false;
    }
    let reason = "TSP sender signature did not verify under the cached DID document";
    match force_refresh(resolver, did, guard, reason).await {
        Some(fresh) => fresh.doc != cached.doc,
        None => false,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use affinidi_did_common::DID;
    #[cfg(not(feature = "didcomm"))]
    use affinidi_did_common::Document;
    #[cfg(feature = "didcomm")]
    use affinidi_did_common::document::DocumentExt;
    use affinidi_did_resolver_cache_sdk::{MethodName, Resolution, Resolver, config};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    /// A `did:web` resolver serving whatever document the test sets, counting
    /// its resolutions.
    #[derive(Clone, Default)]
    pub(crate) struct SwappableWeb {
        pub(crate) docs: Arc<Mutex<HashMap<String, Document>>>,
        pub(crate) calls: Arc<AtomicUsize>,
    }

    impl SwappableWeb {
        pub(crate) fn set(&self, doc: serde_json::Value) {
            let doc: Document = serde_json::from_value(doc).expect("valid DID document");
            self.docs
                .lock()
                .unwrap()
                .insert(doc.id.as_str().to_string(), doc);
        }

        pub(crate) fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        /// A local cache client resolving `did:web` through this resolver.
        pub(crate) async fn client(&self) -> DIDCacheClient {
            let mut client = DIDCacheClient::new(config::DIDCacheConfigBuilder::default().build())
                .await
                .expect("local DID cache client");
            client.set_resolver(MethodName::Web, Box::new(self.clone()));
            client
        }
    }

    impl Resolver for SwappableWeb {
        fn name(&self) -> &str {
            "SwappableWeb"
        }

        fn resolve(&self, did: &DID) -> Resolution {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.docs
                .lock()
                .unwrap()
                .get(&did.to_string())
                .cloned()
                .map(Ok)
        }
    }

    fn doc_with(did: &str, fragments: &[&str]) -> serde_json::Value {
        let ids: Vec<String> = fragments.iter().map(|f| format!("{did}#{f}")).collect();
        serde_json::json!({
            "id": did,
            "verificationMethod": ids.iter().map(|id| serde_json::json!({
                "id": id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
            })).collect::<Vec<_>>(),
            "keyAgreement": ids,
        })
    }

    #[cfg(feature = "didcomm")]
    fn names(kid: &str) -> impl Fn(&Document) -> bool + '_ {
        move |doc| doc.get_verification_method(kid).is_some()
    }

    #[test]
    fn guard_allows_one_refresh_per_did_per_cooldown() {
        let guard = RefreshGuard::new(Duration::from_secs(60), 2);
        assert!(guard.try_claim("did:web:a"));
        assert!(
            !guard.try_claim("did:web:a"),
            "second claim inside the window"
        );
        assert!(guard.try_claim("did:web:b"), "other DIDs are independent");
        assert!(
            !guard.try_claim("did:web:c"),
            "a full set of live entries refuses a new DID"
        );

        let expired = RefreshGuard::new(Duration::ZERO, 1);
        assert!(expired.try_claim("did:web:a"));
        assert!(
            expired.try_claim("did:web:a"),
            "claimable again once expired"
        );
        assert!(expired.try_claim("did:web:b"), "expired entries are pruned");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn missing_kid_re_resolves_once_within_the_window() {
        let did = "did:web:rotated.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16);

        // Cache the old document, then rotate.
        client.resolve(did).await.unwrap();
        assert_eq!(web.calls(), 1);
        web.set(doc_with(did, &["new"]));

        let new_kid = format!("{did}#new");
        let doc = resolve_for_kid_with(&client, did, &new_kid, names(&new_kid), &guard)
            .await
            .unwrap();
        assert!(doc.get_verification_method(&new_kid).is_some());
        assert_eq!(web.calls(), 2, "one forced re-resolution");

        // Still missing within the window: no second re-resolution.
        let other = format!("{did}#unknown");
        resolve_for_kid_with(&client, did, &other, names(&other), &guard)
            .await
            .unwrap();
        assert_eq!(web.calls(), 2, "the cool-down holds");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn present_kid_does_not_re_resolve() {
        let did = "did:web:steady.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["k"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16);

        client.resolve(did).await.unwrap();
        let kid = format!("{did}#k");
        resolve_for_kid_with(&client, did, &kid, names(&kid), &guard)
            .await
            .unwrap();
        assert_eq!(web.calls(), 1, "a key that is present needs no refresh");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn fresh_document_is_not_re_resolved() {
        let did = "did:web:fresh.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["k"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16);

        // Not cached yet: the first resolution is already fresh.
        let kid = format!("{did}#missing");
        resolve_for_kid_with(&client, did, &kid, names(&kid), &guard)
            .await
            .unwrap();
        assert_eq!(web.calls(), 1);
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn tsp_refresh_reports_a_changed_document_once() {
        let did = "did:web:tsp-rotated.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16);

        client.resolve(did).await.unwrap();
        web.set(doc_with(did, &["new"]));
        assert!(refresh_if_stale_with(&client, did, &guard).await);
        assert_eq!(web.calls(), 2);
        assert!(!refresh_if_stale_with(&client, did, &guard).await);
        assert_eq!(web.calls(), 2, "the cool-down holds");

        let steady = "did:web:tsp-steady.example";
        web.set(doc_with(steady, &["k"]));
        client.resolve(steady).await.unwrap();
        assert!(
            !refresh_if_stale_with(&client, steady, &guard).await,
            "an unchanged document is not worth a retry"
        );
    }
}
