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
//! - at most [`REFRESH_BURST`] forced re-resolutions at once and
//!   [`REFRESH_PER_SEC`] a second after that, across **all** DIDs: however
//!   many DIDs a sender names, the extra outbound fetches stay bounded. When
//!   that budget is spent, a message or login is handled exactly as if this
//!   module did not exist (the cached document is used);
//! - the DIDs held in their cool-down are capped ([`MAX_TRACKED_DIDS`]); past
//!   it the oldest are forgotten, so a full set never refuses a new DID;
//! - a caller may turn re-resolution off for work it runs
//!   ([`without_refresh`]), as a login does for a DID with no account here.
//!
//! A DIDComm envelope names its sender key (`skid`, or the JWS `kid`), so its
//! refresh runs only when that key id is missing from the document, never on a
//! bad tag or signature under a key that is present. A TSP envelope names no
//! key; see [`refresh_if_stale`].

use std::{
    collections::{HashMap, VecDeque},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

#[cfg(feature = "didcomm")]
use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, ResolveResponse};
use affinidi_messaging_mediator_common::{log_pseudonym::redact_did_in, store::MediatorStore};
use tracing::{debug, info};

/// The least time between two forced re-resolutions of the same DID.
pub(crate) const REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// The most DIDs held in their cool-down at once.
const MAX_TRACKED_DIDS: usize = 10_000;

/// Forced re-resolutions allowed a second, across all DIDs, once the burst
/// is spent.
pub(crate) const REFRESH_PER_SEC: u32 = 10;

/// Forced re-resolutions allowed at once, across all DIDs.
pub(crate) const REFRESH_BURST: u32 = 20;

/// What [`RefreshGuard::try_claim`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claim {
    /// Re-resolve the DID now.
    Granted,
    /// The DID was re-resolved within its cool-down.
    CoolingDown,
    /// The global budget of forced re-resolutions is spent for now.
    BudgetSpent,
}

/// The guard's state, under one lock.
struct GuardState {
    /// When each DID in its cool-down was last refreshed.
    last: HashMap<String, Instant>,
    /// The claims in the order they were granted (so oldest first), for
    /// pruning and eviction without scanning the map. An entry whose time no
    /// longer matches `last` was superseded and is skipped.
    order: VecDeque<(String, Instant)>,
    /// Tokens left in the global budget.
    tokens: f64,
    /// When `tokens` was last topped up.
    refilled: Instant,
}

/// Which DIDs were refreshed recently, so each is refreshed at most once per
/// cool-down, and how much of the global re-resolution budget is left.
pub(crate) struct RefreshGuard {
    cooldown: Duration,
    max_tracked: usize,
    per_sec: f64,
    burst: f64,
    state: Mutex<GuardState>,
}

impl RefreshGuard {
    pub(crate) fn new(cooldown: Duration, max_tracked: usize, per_sec: u32, burst: u32) -> Self {
        Self {
            cooldown,
            max_tracked: max_tracked.max(1),
            per_sec: f64::from(per_sec),
            burst: f64::from(burst),
            state: Mutex::new(GuardState {
                last: HashMap::new(),
                order: VecDeque::new(),
                tokens: f64::from(burst),
                refilled: Instant::now(),
            }),
        }
    }

    /// Claim the right to refresh `did` now: granted at most once per
    /// cool-down for a DID, and only while the global budget lasts.
    pub(crate) fn try_claim(&self, did: &str) -> Claim {
        self.try_claim_at(did, Instant::now())
    }

    fn try_claim_at(&self, did: &str, now: Instant) -> Claim {
        // A poisoned lock only means another thread panicked mid-update; the
        // state is still valid.
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let st = &mut *st;

        // Forget expired claims, oldest first: each claim is pushed once and
        // popped once, so this is amortised O(1) a call.
        while let Some((front, at)) = st.order.front() {
            if now.saturating_duration_since(*at) < self.cooldown {
                break;
            }
            if st.last.get(front) == Some(at) {
                st.last.remove(front);
            }
            st.order.pop_front();
        }

        if let Some(at) = st.last.get(did)
            && now.saturating_duration_since(*at) < self.cooldown
        {
            return Claim::CoolingDown;
        }

        let elapsed = now.saturating_duration_since(st.refilled).as_secs_f64();
        st.tokens = (st.tokens + elapsed * self.per_sec).min(self.burst);
        st.refilled = now;
        if st.tokens < 1.0 {
            return Claim::BudgetSpent;
        }
        st.tokens -= 1.0;

        st.last.insert(did.to_string(), now);
        st.order.push_back((did.to_string(), now));
        // Full of live claims: forget the oldest rather than refuse this one.
        // The global budget, not this set, bounds the fetches.
        while st.order.len() > self.max_tracked {
            if let Some((old, at)) = st.order.pop_front()
                && st.last.get(&old) == Some(&at)
            {
                st.last.remove(&old);
            }
        }
        Claim::Granted
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.state.lock().unwrap().last.len()
    }
}

static GUARD: LazyLock<RefreshGuard> = LazyLock::new(|| {
    RefreshGuard::new(
        REFRESH_COOLDOWN,
        MAX_TRACKED_DIDS,
        REFRESH_PER_SEC,
        REFRESH_BURST,
    )
});

tokio::task_local! {
    /// Set (to `false`) while a caller's work must not force a re-resolution.
    static REFRESH_ALLOWED: bool;
}

/// Run `work` with forced re-resolution turned off: every DID it resolves is
/// read from the cache as before this module existed. A login uses this for
/// a sender with no account here, so an unauthenticated caller cannot make
/// the mediator fetch a DID of its choosing a second time.
#[cfg(any(feature = "didcomm", test))]
pub(crate) async fn without_refresh<F: std::future::Future>(work: F) -> F::Output {
    REFRESH_ALLOWED.scope(false, work).await
}

/// Whether the current task may force a re-resolution.
fn refresh_allowed() -> bool {
    REFRESH_ALLOWED.try_with(|allowed| *allowed).unwrap_or(true)
}

/// Whether `did` has an account on this mediator: the gate for re-resolving
/// on an unauthenticated path, so a caller naming a DID of its choosing
/// cannot make the mediator fetch it twice. A lookup that fails counts as no
/// account (re-resolution is an optimisation, never worth a fetch on doubt).
pub(crate) async fn has_account(store: &dyn MediatorStore, did: &str) -> bool {
    match store
        .account_exists(&affinidi_messaging_mediator_common::did_identity::did_hash(
            did,
        ))
        .await
    {
        Ok(exists) => exists,
        Err(e) => {
            debug!(
                did = %crate::log_events::did_log(did),
                "account lookup failed ({e}); not re-resolving the DID"
            );
            false
        }
    }
}

/// Whether `response` could be stale: it came from the cache and the method's
/// documents can change.
fn may_be_stale(response: &ResolveResponse) -> bool {
    response.cache_hit && response.method.is_mutable()
}

/// Evict `did` from the cache and resolve it again, if its cool-down and the
/// global budget allow.
async fn force_refresh(
    resolver: &DIDCacheClient,
    did: &str,
    guard: &RefreshGuard,
    reason: &str,
) -> Option<ResolveResponse> {
    if !refresh_allowed() {
        return None;
    }
    match guard.try_claim(did) {
        Claim::Granted => {}
        Claim::CoolingDown => {
            debug!(
                did = %crate::log_events::did_log(did),
                "{reason}; not re-resolving: refreshed within the last {}s",
                guard.cooldown.as_secs()
            );
            return None;
        }
        Claim::BudgetSpent => {
            debug!(
                did = %crate::log_events::did_log(did),
                "{reason}; not re-resolving: the budget of forced re-resolutions is spent \
                 ({REFRESH_BURST} at once, {REFRESH_PER_SEC}/s)"
            );
            return None;
        }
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
                "re-resolving the DID failed: {}",
                redact_did_in(&e.to_string(), did)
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
    if !refresh_allowed() {
        return false;
    }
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
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);
        assert_eq!(guard.try_claim("did:web:a"), Claim::Granted);
        assert_eq!(
            guard.try_claim("did:web:a"),
            Claim::CoolingDown,
            "second claim inside the window"
        );
        assert_eq!(
            guard.try_claim("did:web:b"),
            Claim::Granted,
            "other DIDs are independent"
        );

        let expired = RefreshGuard::new(Duration::ZERO, 1, 10, 20);
        assert_eq!(expired.try_claim("did:web:a"), Claim::Granted);
        assert_eq!(
            expired.try_claim("did:web:a"),
            Claim::Granted,
            "claimable again once expired"
        );
        assert_eq!(expired.try_claim("did:web:b"), Claim::Granted);
        assert!(expired.tracked() <= 1, "expired entries are pruned");
    }

    #[test]
    fn full_set_of_live_claims_does_not_block_a_new_did() {
        let guard = RefreshGuard::new(Duration::from_secs(60), 2, 1000, 1000);
        assert_eq!(guard.try_claim("did:web:a"), Claim::Granted);
        assert_eq!(guard.try_claim("did:web:b"), Claim::Granted);
        assert_eq!(
            guard.try_claim("did:web:c"),
            Claim::Granted,
            "a full set of live entries never refuses a new DID"
        );
        assert_eq!(guard.tracked(), 2, "the oldest entry is forgotten");
        assert_eq!(guard.try_claim("did:web:c"), Claim::CoolingDown);
        assert_eq!(guard.try_claim("did:web:b"), Claim::CoolingDown);
    }

    #[test]
    fn global_budget_caps_forced_re_resolutions() {
        let guard = RefreshGuard::new(Duration::from_secs(60), 10_000, 10, 20);
        let start = Instant::now();
        let granted = (0..100)
            .filter(|i| guard.try_claim_at(&format!("did:web:{i}"), start) == Claim::Granted)
            .count();
        assert_eq!(granted, 20, "the burst, however many DIDs are named");
        assert_eq!(
            guard.try_claim_at("did:web:another", start),
            Claim::BudgetSpent
        );
        // A refused claim leaves the DID free to claim once the budget refills.
        let later = start + Duration::from_millis(500);
        let granted = (100..200)
            .filter(|i| guard.try_claim_at(&format!("did:web:{i}"), later) == Claim::Granted)
            .count();
        assert_eq!(granted, 5, "refilled at 10 a second");
        assert_eq!(
            guard.try_claim_at("did:web:another", later + Duration::from_secs(1)),
            Claim::Granted
        );
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn spent_budget_falls_back_to_the_cached_document() {
        let did = "did:web:budget.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 0, 0);

        client.resolve(did).await.unwrap();
        web.set(doc_with(did, &["new"]));
        let new_kid = format!("{did}#new");
        let doc = resolve_for_kid_with(&client, did, &new_kid, names(&new_kid), &guard)
            .await
            .unwrap();
        assert!(
            doc.get_verification_method(&new_kid).is_none(),
            "the cached document, as before re-resolution existed"
        );
        assert_eq!(web.calls(), 1, "no forced re-resolution");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn without_refresh_never_re_resolves() {
        let did = "did:web:unknown-sender.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);

        client.resolve(did).await.unwrap();
        let kid = format!("{did}#missing");
        without_refresh(resolve_for_kid_with(
            &client,
            did,
            &kid,
            names(&kid),
            &guard,
        ))
        .await
        .unwrap();
        assert_eq!(web.calls(), 1);
        assert_eq!(guard.tracked(), 0, "no claim taken");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn missing_kid_re_resolves_once_within_the_window() {
        let did = "did:web:rotated.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);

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
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);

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
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);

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
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);

        client.resolve(did).await.unwrap();
        web.set(doc_with(did, &["new"]));
        assert!(
            !without_refresh(refresh_if_stale_with(&client, did, &guard)).await,
            "turned off for the caller: no re-resolution"
        );
        assert_eq!(web.calls(), 1);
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
