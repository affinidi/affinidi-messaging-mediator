//! Re-resolving a sender's DID whose cached document is stale.
//!
//! The mediator resolves a sender's keys through the DID resolver cache. A
//! mutable DID (`did:webvh`, `did:web`, ...) can rotate a key at any time, and
//! until the cached document expires (`[did_resolver] cache_ttl`) the mediator
//! does not know the new key: every message or login that names it is refused.
//!
//! When the key a message names is **absent** from the cached document, the
//! DID is resolved once more, so the new key is found on the first attempt.
//!
//! The signing keys of Trust Task proofs and mux statements have a limit of
//! their own, in the resolver that looks them up
//! (`trust_task_verify::signing_key_resolver`), with the same
//! [`REFRESH_COOLDOWN`]; the rest of this page is about message envelopes.
//!
//! # Opt-in only
//!
//! Forced re-resolution is off unless the caller turned it on, for one DID,
//! around the work that may need it:
//!
//! - [`with_refresh`] for a DID whose gate the caller has already passed: a
//!   TSP login or message whose sender has an account here (checked on the
//!   DID that is re-resolved), or the mediator's own VTA on the loopback;
//! - [`with_refresh_if_account`] for a DID named by an envelope not yet
//!   opened (DIDComm): the account check runs on that DID, lazily, only when
//!   a re-resolution is about to happen, so a message whose keys are all
//!   cached costs no store lookup.
//!
//! A scope names exactly one DID; a re-resolution of any other DID inside it
//! (another layer's signer, say) does not run. Work outside any scope never
//! forces a re-resolution, so a path that forgets to opt in behaves exactly as
//! before this module existed: it fails closed, not open.
//!
//! # Bounds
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
//!   it the oldest are forgotten, so a full set never refuses a new DID.
//!
//! # Unverified sender names
//!
//! The DID a gate checks is the one the envelope names before anything is
//! verified (a DIDComm `skid`, a TSP sender VID): it has to be, since its keys
//! are what is being looked up. So anyone can name an account that exists
//! here and, with a key id that DID does not publish, cause one re-resolution
//! of it. That costs at most one fetch per DID per [`REFRESH_COOLDOWN`], inside
//! the global budget, and only of a DID with an account here; a DID with no
//! account, which anyone can make up, is never re-resolved.
//!
//! # A failed re-resolution
//!
//! The DID is evicted from the cache and resolved again (the cache client has
//! no resolve that bypasses its cache). If that resolution fails, the document
//! that was cached is put back, so the DID's current keys keep working rather
//! than every later message paying for a fetch that fails. It is put back for
//! [`RESTORE_TTL`] only, not a fresh cache lifetime, and at most once per DID
//! per [`RESTORE_WINDOW`]: a failed re-resolution never extends how long a
//! possibly stale document is trusted by more than [`RESTORE_TTL`], and a DID
//! whose host keeps failing is not kept on a stale document.
//!
//! A DIDComm envelope names its sender key (`skid`, or the JWS `kid`), so its
//! refresh runs only when that key id is missing from the document, never on a
//! bad tag or signature under a key that is present. A TSP envelope names no
//! key; see [`refresh_if_stale`].

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

#[cfg(feature = "didcomm")]
use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, ResolveResponse};
use affinidi_messaging_mediator_common::{
    did_identity::account_did, log_pseudonym::redact_did_in, store::MediatorStore,
};
use tracing::{debug, info};

/// The least time between two forced re-resolutions of the same DID.
pub(crate) const REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// The least time between two restores of the same DID's cached document
/// after a failed re-resolution (see the module notes).
pub(crate) const RESTORE_WINDOW: Duration = Duration::from_secs(3600);

/// How long a document put back after a failed re-resolution stays cached
/// (see the module notes). After this it is evicted and the DID resolved as
/// usual.
pub(crate) const RESTORE_TTL: Duration = Duration::from_secs(300);

/// The most DIDs held in their cool-down (or restore window) at once.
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

/// DIDs seen within a window, oldest first, capped.
#[derive(Default)]
struct Recent {
    /// When each DID in its window was last recorded.
    last: HashMap<String, Instant>,
    /// The records in the order they were made (so oldest first), for
    /// pruning and eviction without scanning the map. An entry whose time no
    /// longer matches `last` was superseded and is skipped.
    order: VecDeque<(String, Instant)>,
}

impl Recent {
    /// Forget records older than `window`, oldest first: each record is
    /// pushed once and popped once, so this is amortised O(1) a call.
    fn prune(&mut self, now: Instant, window: Duration) {
        while let Some((front, at)) = self.order.front() {
            if now.saturating_duration_since(*at) < window {
                break;
            }
            if self.last.get(front) == Some(at) {
                self.last.remove(front);
            }
            self.order.pop_front();
        }
    }

    fn within(&self, did: &str, now: Instant, window: Duration) -> bool {
        self.last
            .get(did)
            .is_some_and(|at| now.saturating_duration_since(*at) < window)
    }

    /// Record `did` at `now`. Full of live records: forget the oldest rather
    /// than refuse this one.
    fn record(&mut self, did: &str, now: Instant, max: usize) {
        self.last.insert(did.to_string(), now);
        self.order.push_back((did.to_string(), now));
        while self.order.len() > max {
            if let Some((old, at)) = self.order.pop_front()
                && self.last.get(&old) == Some(&at)
            {
                self.last.remove(&old);
            }
        }
    }
}

/// The guard's state, under one lock.
struct GuardState {
    /// The DIDs in their re-resolution cool-down.
    claims: Recent,
    /// The DIDs whose cached document was restored within the restore window.
    restored: Recent,
    /// Tokens left in the global budget.
    tokens: f64,
    /// When `tokens` was last topped up.
    refilled: Instant,
}

/// Which DIDs were refreshed recently, so each is refreshed at most once per
/// cool-down, and how much of the global re-resolution budget is left.
pub(crate) struct RefreshGuard {
    cooldown: Duration,
    restore_window: Duration,
    restore_ttl: Duration,
    max_tracked: usize,
    per_sec: f64,
    burst: f64,
    state: Mutex<GuardState>,
    /// The DIDs being re-resolved now, and until when those that were count as
    /// such.
    running: Arc<Mutex<HashMap<String, Option<Instant>>>>,
}

/// How long a re-resolution counts as running after its end: longer than a
/// message that read the document from before it is being handled.
const RUNNING_AFTER: Duration = Duration::from_secs(2);

/// A forced re-resolution, until dropped.
pub(crate) struct Running {
    did: String,
    all: Arc<Mutex<HashMap<String, Option<Instant>>>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let now = Instant::now();
        let mut all = self.all.lock().unwrap_or_else(|e| e.into_inner());
        all.retain(|_, until| until.is_none_or(|until| until > now));
        all.insert(std::mem::take(&mut self.did), Some(now + RUNNING_AFTER));
    }
}

impl RefreshGuard {
    pub(crate) fn new(cooldown: Duration, max_tracked: usize, per_sec: u32, burst: u32) -> Self {
        Self {
            cooldown,
            restore_window: RESTORE_WINDOW,
            restore_ttl: RESTORE_TTL,
            max_tracked: max_tracked.max(1),
            per_sec: f64::from(per_sec),
            burst: f64::from(burst),
            state: Mutex::new(GuardState {
                claims: Recent::default(),
                restored: Recent::default(),
                tokens: f64::from(burst),
                refilled: Instant::now(),
            }),
            running: Default::default(),
        }
    }

    fn running(&self, did: &str) -> Running {
        let mut all = self.running.lock().unwrap_or_else(|e| e.into_inner());
        all.insert(did.into(), None);
        Running {
            did: did.into(),
            all: self.running.clone(),
        }
    }

    /// Whether `did` is being re-resolved, or was a moment ago.
    fn is_running(&self, did: &str) -> bool {
        let all = self.running.lock().unwrap_or_else(|e| e.into_inner());
        all.get(did)
            .is_some_and(|until| until.is_none_or(|until| until > Instant::now()))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GuardState> {
        // A poisoned lock only means another thread panicked mid-update; the
        // state is still valid.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Claim the right to refresh `did` now: granted at most once per
    /// cool-down for a DID, and only while the global budget lasts.
    pub(crate) fn try_claim(&self, did: &str) -> Claim {
        self.try_claim_at(did, Instant::now())
    }

    fn try_claim_at(&self, did: &str, now: Instant) -> Claim {
        let mut st = self.lock();
        let st = &mut *st;

        st.claims.prune(now, self.cooldown);
        if st.claims.within(did, now, self.cooldown) {
            return Claim::CoolingDown;
        }

        let elapsed = now.saturating_duration_since(st.refilled).as_secs_f64();
        st.tokens = (st.tokens + elapsed * self.per_sec).min(self.burst);
        st.refilled = now;
        if st.tokens < 1.0 {
            return Claim::BudgetSpent;
        }
        st.tokens -= 1.0;

        // The global budget, not this set, bounds the fetches.
        st.claims.record(did, now, self.max_tracked);
        Claim::Granted
    }

    /// Claim the right to put `did`'s previous document back in the cache
    /// after a failed re-resolution: at most once per restore window.
    fn try_restore(&self, did: &str) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        st.restored.prune(now, self.restore_window);
        if st.restored.within(did, now, self.restore_window) {
            return false;
        }
        st.restored.record(did, now, self.max_tracked);
        true
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().claims.last.len()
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

/// What a re-resolution inside a scope still has to pass.
#[derive(Clone)]
enum Gate {
    /// Nothing more: the caller checked the DID before entering the scope.
    #[cfg(any(feature = "tsp", all(feature = "vta", feature = "didcomm"), test))]
    Passed,
    /// The DID must have an account in this store.
    #[cfg(feature = "didcomm")]
    Account(std::sync::Arc<dyn MediatorStore>),
}

/// The one DID the current task may force a re-resolution of.
#[derive(Clone)]
struct RefreshScope {
    did: String,
    gate: Gate,
}

tokio::task_local! {
    /// Set while a caller's work may force a re-resolution of one DID. Unset
    /// (the default) means never.
    static REFRESH_SCOPE: RefreshScope;
}

/// Run `work` with forced re-resolution of `did`, and only `did`, turned on.
///
/// For a DID whose gate the caller has already passed: a sender with an
/// account here (checked with [`has_account`] on this very DID), or a sender
/// the mediator trusts (its own VTA).
#[cfg(any(feature = "tsp", all(feature = "vta", feature = "didcomm"), test))]
pub(crate) async fn with_refresh<F: std::future::Future>(did: &str, work: F) -> F::Output {
    REFRESH_SCOPE
        .scope(
            RefreshScope {
                did: did.to_string(),
                gate: Gate::Passed,
            },
            work,
        )
        .await
}

/// Run `work` with forced re-resolution of `did` turned on if `did` has an
/// account in `store`, checked only when a re-resolution is about to run.
/// With no `did`, `work` runs with re-resolution off.
///
/// For a DID an unopened envelope names (a DIDComm `skid`): see the module
/// notes for what an unverified name can cost.
#[cfg(feature = "didcomm")]
pub(crate) async fn with_refresh_if_account<F: std::future::Future>(
    store: std::sync::Arc<dyn MediatorStore>,
    did: Option<&str>,
    work: F,
) -> F::Output {
    match did {
        Some(did) => {
            REFRESH_SCOPE
                .scope(
                    RefreshScope {
                        did: did.to_string(),
                        gate: Gate::Account(store),
                    },
                    work,
                )
                .await
        }
        None => work.await,
    }
}

/// The current scope's gate, if the current task may re-resolve `did`.
fn scope_for(did: &str) -> Option<Gate> {
    REFRESH_SCOPE
        .try_with(|scope| (scope.did == did).then(|| scope.gate.clone()))
        .ok()
        .flatten()
}

/// Whether the current task may force a re-resolution of `did` now: inside a
/// scope naming `did`, whose gate `did` passes.
async fn refresh_permitted(did: &str) -> bool {
    match scope_for(did) {
        None => false,
        #[cfg(any(feature = "tsp", all(feature = "vta", feature = "didcomm"), test))]
        Some(Gate::Passed) => true,
        #[cfg(feature = "didcomm")]
        Some(Gate::Account(store)) => has_account(&*store, did).await,
    }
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

/// Resolve `did` again, bypassing its cached document, if the current scope,
/// its cool-down and the global budget allow. When the fresh resolution
/// fails, the document that was cached is put back (see the module notes).
async fn force_refresh(
    resolver: &DIDCacheClient,
    did: &str,
    guard: &RefreshGuard,
    reason: &str,
) -> Option<ResolveResponse> {
    if !refresh_permitted(did).await {
        return None;
    }
    match guard.try_claim(did) {
        Claim::Granted => {}
        Claim::CoolingDown => {
            if guard.is_running(did) {
                crate::lookups::unfinished();
            }
            debug!(
                did = %crate::log_events::did_log(did),
                "{reason}; not re-resolving: refreshed within the last {}s",
                guard.cooldown.as_secs()
            );
            return None;
        }
        Claim::BudgetSpent => {
            crate::lookups::unfinished();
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
    let previous = resolver.remove(did).await;
    match crate::lookups::again(resolver, did, Some(guard.running(did))).await {
        Ok(response) => Some(response),
        Err(e) => {
            let restore = previous.filter(|_| guard.try_restore(did));
            info!(
                did = %crate::log_events::did_log(did),
                restored = restore.is_some(),
                "re-resolving the DID failed: {}",
                affinidi_messaging_mediator_common::tasks::forwarding::peer_text::sanitize(
                    &redact_did_in(&e, did)
                )
            );
            if let Some(doc) = restore {
                restore_cached(resolver, did, doc, guard.restore_ttl).await;
            }
            None
        }
    }
}

/// Put `doc` back in `resolver`'s cache as `did`'s document, under the key
/// the cache client uses (the DID with any did:scid `src` locator removed),
/// for `ttl` only. `add_did_document` would insert it but takes the client
/// mutably, and either way the cache gives the entry a full cache lifetime:
/// so it is evicted after `ttl`, unless the cache by then holds another
/// document for the DID.
async fn restore_cached(
    resolver: &DIDCacheClient,
    did: &str,
    doc: affinidi_did_common::Document,
    ttl: Duration,
) {
    let cache = resolver.get_cache();
    let key = DIDCacheClient::hash_did(&account_did(did));
    cache.insert(key, doc.clone()).await;
    tokio::spawn(async move {
        tokio::time::sleep(ttl).await;
        if cache.get(&key).await.as_ref() == Some(&doc) {
            cache.invalidate(&key).await;
        }
    });
}

/// Resolve `did` for the key `kid`, which `has_kid` looks for in a document.
///
/// When the cached document lacks the key and the current task opted in for
/// `did` ([`with_refresh`], [`with_refresh_if_account`]), the DID is
/// re-resolved once (see the module notes for the bounds) and the fresh
/// document returned. The caller reads the key from the document returned,
/// whether or not it has it.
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
    let (doc, fresh) = crate::lookups::document(resolver, did).await.ok()?;
    if fresh || has_kid(&doc) {
        return Some(doc);
    }
    let response = crate::lookups::again(resolver, did, None::<Running>)
        .await
        .ok()?;
    if !may_be_stale(&response) {
        return Some(response.doc);
    }
    // The kid is attacker-chosen text: Debug escapes it for the log line, and
    // `cut` bounds it.
    let kid = crate::log_events::cut(kid);
    let reason = format!("sender key {kid:?} is not in the cached DID document");
    match force_refresh(resolver, did, guard, &reason).await {
        Some(fresh) => Some(fresh.doc),
        None => Some(response.doc),
    }
}

/// After a TSP message from `did` failed to verify under the cached keys,
/// re-resolve `did` once if the current task opted in for it (see the module
/// notes for the bounds). Returns `true` when the document changed, so opening
/// the message again may succeed.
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
    if scope_for(did).is_none() {
        return false;
    }
    if !matches!(
        crate::lookups::document(resolver, did).await,
        Ok((_, false))
    ) {
        return false;
    }
    let Ok(cached) = crate::lookups::again(resolver, did, None::<Running>).await else {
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
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        let doc = with_refresh(
            did,
            resolve_for_kid_with(&client, did, &new_kid, names(&new_kid), &guard),
        )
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
    async fn no_scope_never_re_resolves() {
        let did = "did:web:unknown-sender.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);

        client.resolve(did).await.unwrap();
        web.set(doc_with(did, &["new"]));
        let kid = format!("{did}#new");
        let doc = resolve_for_kid_with(&client, did, &kid, names(&kid), &guard)
            .await
            .unwrap();
        assert!(
            doc.get_verification_method(&kid).is_none(),
            "the cached one"
        );
        assert_eq!(web.calls(), 1, "a path that never opted in fails closed");
        assert_eq!(guard.tracked(), 0, "no claim taken");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_scope_for_another_did_does_not_re_resolve() {
        let did = "did:web:inner-signer.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);

        client.resolve(did).await.unwrap();
        web.set(doc_with(did, &["new"]));
        let kid = format!("{did}#new");
        with_refresh(
            "did:web:outer-sender.example",
            resolve_for_kid_with(&client, did, &kid, names(&kid), &guard),
        )
        .await
        .unwrap();
        assert_eq!(web.calls(), 1, "only the DID the scope names");
        assert_eq!(guard.tracked(), 0);
    }

    #[cfg(all(feature = "didcomm", feature = "memory-backend"))]
    #[tokio::test]
    async fn account_gate_re_resolves_only_a_did_with_an_account() {
        use affinidi_messaging_mediator_common::did_identity::did_hash;
        use affinidi_messaging_mediator_common::store::MediatorStoreExt;
        use affinidi_messaging_sdk::protocols::mediator::acls::MediatorACLSet;

        let known = "did:web:account.example";
        let stranger = "did:web:no-account.example";
        let web = SwappableWeb::default();
        let client = web.client().await;
        for did in [known, stranger] {
            web.set(doc_with(did, &["old"]));
            client.resolve(did).await.unwrap();
            web.set(doc_with(did, &["new"]));
        }
        let store = crate::store::MemoryStore::new();
        store
            .account_add(
                &did_hash(known),
                &MediatorACLSet::from_string_ruleset("ALLOW_ALL").unwrap(),
                None,
            )
            .await
            .unwrap();
        let store: Arc<dyn MediatorStore> = Arc::new(store);
        let guard = RefreshGuard::new(Duration::from_secs(60), 16, 10, 20);
        let calls = web.calls();

        let kid = format!("{stranger}#new");
        let doc = with_refresh_if_account(
            store.clone(),
            Some(stranger),
            resolve_for_kid_with(&client, stranger, &kid, names(&kid), &guard),
        )
        .await
        .unwrap();
        assert!(doc.get_verification_method(&kid).is_none());
        assert_eq!(web.calls(), calls, "no account: no re-resolution");
        assert_eq!(guard.tracked(), 0, "and no claim or budget spent");

        let kid = format!("{known}#new");
        let doc = with_refresh_if_account(
            store.clone(),
            Some(known),
            resolve_for_kid_with(&client, known, &kid, names(&kid), &guard),
        )
        .await
        .unwrap();
        assert!(doc.get_verification_method(&kid).is_some());
        assert_eq!(web.calls(), calls + 1, "an account: one re-resolution");

        // A scope opened for the account does not cover another DID.
        let kid = format!("{stranger}#new");
        with_refresh_if_account(
            store,
            Some(known),
            resolve_for_kid_with(&client, stranger, &kid, names(&kid), &guard),
        )
        .await
        .unwrap();
        assert_eq!(web.calls(), calls + 1, "only the DID the scope names");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_failed_re_resolution_keeps_the_cached_document() {
        let did = "did:web:flaky.example";
        let web = SwappableWeb::default();
        web.set(doc_with(did, &["old"]));
        let client = web.client().await;
        let mut guard = RefreshGuard::new(Duration::ZERO, 16, 10, 20);
        guard.restore_ttl = Duration::from_millis(200);

        client.resolve(did).await.unwrap();
        // The host stops answering.
        web.docs.lock().unwrap().clear();
        let missing = format!("{did}#missing");
        let doc = with_refresh(
            did,
            resolve_for_kid_with(&client, did, &missing, names(&missing), &guard),
        )
        .await
        .unwrap();
        let old = format!("{did}#old");
        assert!(doc.get_verification_method(&old).is_some());
        assert_eq!(web.calls(), 2, "one failed re-resolution");

        let cached = client.resolve(did).await.expect("still cached");
        assert!(
            cached.cache_hit,
            "put back, not left for every message to fetch"
        );
        assert!(cached.doc.get_verification_method(&old).is_some());
        assert_eq!(web.calls(), 2);

        // Put back for the restore lifetime only, not a fresh cache lifetime.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            client.resolve(did).await.is_err(),
            "evicted once its restore lifetime is over"
        );
        assert_eq!(web.calls(), 3);
        web.set(doc_with(did, &["old"]));
        client.resolve(did).await.unwrap();
        web.docs.lock().unwrap().clear();
        assert_eq!(web.calls(), 4);

        // Restored at most once a window: a second failure leaves it evicted,
        // so a host that keeps failing does not keep a stale document alive.
        with_refresh(
            did,
            resolve_for_kid_with(&client, did, &missing, names(&missing), &guard),
        )
        .await
        .unwrap();
        assert_eq!(web.calls(), 5);
        assert!(client.resolve(did).await.is_err(), "not restored twice");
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
        let doc = with_refresh(
            did,
            resolve_for_kid_with(&client, did, &new_kid, names(&new_kid), &guard),
        )
        .await
        .unwrap();
        assert!(doc.get_verification_method(&new_kid).is_some());
        assert_eq!(web.calls(), 2, "one forced re-resolution");

        // Still missing within the window: no second re-resolution.
        let other = format!("{did}#unknown");
        with_refresh(
            did,
            resolve_for_kid_with(&client, did, &other, names(&other), &guard),
        )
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
        with_refresh(
            did,
            resolve_for_kid_with(&client, did, &kid, names(&kid), &guard),
        )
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
        with_refresh(
            did,
            resolve_for_kid_with(&client, did, &kid, names(&kid), &guard),
        )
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
            !refresh_if_stale_with(&client, did, &guard).await,
            "no scope: no re-resolution"
        );
        assert!(
            !with_refresh(
                "did:web:other.example",
                refresh_if_stale_with(&client, did, &guard)
            )
            .await,
            "a scope for another DID: no re-resolution"
        );
        assert_eq!(web.calls(), 1);
        assert!(with_refresh(did, refresh_if_stale_with(&client, did, &guard)).await);
        assert_eq!(web.calls(), 2);
        assert!(!with_refresh(did, refresh_if_stale_with(&client, did, &guard)).await);
        assert_eq!(web.calls(), 2, "the cool-down holds");

        let steady = "did:web:tsp-steady.example";
        web.set(doc_with(steady, &["k"]));
        client.resolve(steady).await.unwrap();
        assert!(
            !with_refresh(steady, refresh_if_stale_with(&client, steady, &guard)).await,
            "an unchanged document is not worth a retry"
        );
    }
}
