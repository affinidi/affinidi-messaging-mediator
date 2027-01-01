//! Looking up DID documents without holding up a connection.
//!
//! A message can name a DID whose host answers slowly or not at all. A frame of
//! a client's websocket is handled in the connection's loop, one after
//! another, under a [`Ticket`]. Once its recipient is known it stands in the
//! line of its sender and that recipient ([`for_recipient`]). If it then has
//! to wait, for a frame ahead of it or for a document that is not cached, it
//! takes a place and *leaves*: the loop hands the unfinished work to a task and
//! reads on.
//!
//! - **Places** are counted per account, over all its connections. With none
//!   free the connection stands still for a moment, then look-ups fail.
//! - **Order** is kept from one sender to one recipient, until the message is
//!   stored or refused. A frame that finds no place does not stand in line, so
//!   under overload it can overtake.
//! - **Look-ups** are shared by all frames of the account that wait for the
//!   same DID, and limited per domain. One runs on for the cache after its
//!   frames gave up.
//! - Before the recipient is known, the only document looked up is the
//!   sender's. That happens in the loop, with little time for any sender but
//!   the connection's own DID.
//!
//! Work outside a ticket (HTTP requests, relay sockets) holds up nobody but its
//! own sender, and gets a time limit only.
//!
//! | Limit ([`Limits`]) | Value | Counted for |
//! |---|---|---|
//! | frames waiting for a document | 32 | account |
//! | frames waiting for one ahead | 32 | account |
//! | the first, for one mux member | 16 | account and member |
//! | bytes of waiting frames | 8 MiB | account |
//! | frames, bytes in all | 4096, 128 MiB | shared evenly by the accounts |
//! | look-ups running | 32 | account; the oldest unwanted one ends |
//! | look-ups at one domain | 8, a ninth waits 1 s | account and domain |
//! | a frame waits | 20 s; 5 s when crowded | frame |
//! | a relayed message waits | 1 s | message |
//! | it is held for the document of a next hop with an account here | 20 to 30 s from its first attempt | message |
//! | that such a document did not come is remembered | 5 min, 4096 DIDs | all; the oldest gives way |
//! | documents kept for its next attempt | 90 s, 8 MiB | all; the domain with most gives way |
//! | a mux request about members | 5 s | request |
//! | the loop waits for a place | 1 s in a row, 5 s a minute | connection |
//! | the loop waits for its own DID | 5 s | frame |
//! | the loop waits for another sender | 1 s, 5 s a minute | connection |
//! | such a sender is refused | 60 s, or until cached | connection and DID |

use std::{
    collections::HashMap,
    future::Future,
    net::IpAddr,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::{DIDCacheClient, ResolveResponse, errors::DIDCacheError};
#[cfg(feature = "didcomm")]
use affinidi_messaging_mediator_common::store::{MediatorStore, TrustTaskClaim};
use affinidi_messaging_mediator_common::{did_identity::account_did, errors::MediatorError};
use affinidi_messaging_sdk::messages::problem_report::{ProblemReportScope, ProblemReportSorter};
use futures_util::{StreamExt, future::BoxFuture};
use http::StatusCode;
use tokio::{
    sync::{Mutex as Line, Notify, OwnedMutexGuard, Semaphore, oneshot, watch},
    time::{Instant, sleep_until, timeout, timeout_at},
};
use tokio_util::{
    sync::CancellationToken,
    task::{AbortOnDropHandle, TaskTracker},
};

use crate::error_codes;

/// The limits, as the table in the module notes shows them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Frames of one account that may wait for a document at once: more than
    /// a client that writes to many new recipients needs, few enough to hold
    /// in memory. As many again may wait for a frame ahead of them.
    places: usize,
    /// Places one member of a mux connection may take: half, so one member
    /// cannot shut out the others.
    member_places: usize,
    /// Bytes one account's waiting frames may hold: eight frames of the
    /// default largest size.
    bytes: usize,
    /// Waiting frames of all accounts together. Shared out evenly between the
    /// accounts that have any, so no account can use up another's share. A
    /// soft limit: frames already waiting stay when the shares shrink.
    all_places: usize,
    /// Bytes of all accounts' waiting frames, shared out the same way.
    all_bytes: usize,
    /// Look-ups at one domain at a time, per account. Four domains are then
    /// needed to take every place.
    per_domain: usize,
    /// How long a look-up waits for its turn at a domain. A healthy host
    /// answers eight look-ups well within it, so recipients that share a host
    /// all pass.
    domain_wait: Duration,
    /// How long a frame waits while its account has room: as long as the
    /// resolver gives a slow host.
    patient: Duration,
    /// The same once more than half the places are taken, for a mux request
    /// about members, for the check of a stored grant and for the document of
    /// the connection's own DID.
    hurried: Duration,
    /// How long a relayed message waits. The mediator that relays it may send
    /// nothing else from the same sender meanwhile; it tries again, and then
    /// finds the document among those kept.
    relayed: Duration,
    /// How long a document found for a relayed message is kept for the next
    /// attempt: longer than the pause before any attempt in the default
    /// settings. The resolver's cache may refuse it while it is full of
    /// documents used more often. The attempts last long enough for two hosts,
    /// one looked up after the other, that need the resolver's whole time.
    kept_for: Duration,
    /// Bytes of kept documents, enough for hundreds of ordinary ones.
    kept_bytes: usize,
    /// What a kept document counts for at least, so that their number is
    /// limited too: to 512.
    kept_least: usize,
    /// How long it is remembered that the document of a next hop with an
    /// account here did not come, so that a host that is down does not delay
    /// every message of a busy account.
    ///
    /// Before that, a relayed message is held for the document, which may name
    /// another mediator ([`held_long_enough`]). A mediator that relays with
    /// three retries or fewer gives up earlier, after about 17 s; the message
    /// is then lost, and its sender gets a report.
    #[cfg(feature = "didcomm")]
    missing_for: Duration,
    /// Next hops remembered so.
    #[cfg(feature = "didcomm")]
    missing_most: usize,
    /// How long a connection stands still in a row, for a place or for the
    /// document of a sender other than its own DID. Short enough that other
    /// messages are not late.
    stand_still: Duration,
    /// How long it stands still in all, for each of the two, until nothing has
    /// made it wait for `recovery`; after that, such frames fail at once.
    stand_still_total: Duration,
    /// See `stand_still_total`. Also how long a connection refuses a sender
    /// whose document did not come in time, unless it arrives.
    recovery: Duration,
    /// Senders one connection remembers as refused: more than can be slow
    /// within `recovery`, and few enough to hold.
    refused_senders: usize,
}

const LIMITS: Limits = Limits {
    places: 32,
    member_places: 16,
    bytes: 8 << 20,
    all_places: 4096,
    all_bytes: 128 << 20,
    per_domain: 8,
    domain_wait: Duration::from_secs(1),
    patient: Duration::from_secs(20),
    hurried: Duration::from_secs(5),
    relayed: Duration::from_secs(1),
    kept_for: Duration::from_secs(90),
    kept_bytes: 8 << 20,
    kept_least: 16 << 10,
    #[cfg(feature = "didcomm")]
    missing_for: Duration::from_secs(300),
    #[cfg(feature = "didcomm")]
    missing_most: 4096,
    stand_still: Duration::from_secs(1),
    stand_still_total: Duration::from_secs(5),
    recovery: Duration::from_secs(60),
    refused_senders: 64,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

type Found = Result<Arc<Document>, String>;

/// A look-up that has not started.
type Work = BoxFuture<'static, Result<Document, String>>;

/// Waiting frames and running look-ups, of all accounts.
pub(crate) struct Lookups {
    limits: Limits,
    /// Cancelled when the mediator stops.
    stop: CancellationToken,
    accounts: Mutex<HashMap<String, Account>>,
    /// Documents found for relayed messages, by DID.
    kept: Mutex<HashMap<String, Kept>>,
    /// Next hops with an account here whose document did not come, and when
    /// that was found.
    missing: Mutex<HashMap<String, Instant>>,
    /// Frames being handled, so that a stopping mediator can wait for them.
    pub(crate) frames: TaskTracker,
    stopping: OnceLock<Instant>,
}

#[derive(Default)]
struct Account {
    /// Places taken: waiting for a document, and for a frame ahead.
    taken: [usize; 2],
    bytes: usize,
    by_sender: HashMap<String, usize>,
    freed: Arc<Notify>,
    lines: HashMap<String, Weak<Line<()>>>,
    running: HashMap<String, Running>,
    domains: HashMap<String, Arc<Semaphore>>,
}

struct Running {
    since: Instant,
    found: Arc<watch::Sender<Option<Found>>>,
    task: AbortOnDropHandle<()>,
}

struct Kept {
    document: Document,
    since: Instant,
    bytes: usize,
}

/// What a frame waits for.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Wait {
    Document = 0,
    Ahead = 1,
}

/// A place in an account's share, given back on drop.
struct Place {
    all: Arc<Lookups>,
    account: String,
    sender: String,
    bytes: usize,
    wait: Wait,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut accounts = lock(&self.all.accounts);
        let Some(account) = accounts.get_mut(&self.account) else {
            return;
        };
        account.taken[self.wait as usize] -= 1;
        account.bytes -= self.bytes;
        if let Some(n) = account.by_sender.get_mut(&self.sender) {
            *n -= 1;
        }
        account.by_sender.retain(|_, n| *n > 0);
        account.freed.notify_waiters();
    }
}

impl Lookups {
    pub(crate) fn new(stop: CancellationToken) -> Arc<Self> {
        Self::with_limits(LIMITS, stop)
    }

    fn with_limits(limits: Limits, stop: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            limits,
            stop,
            accounts: Default::default(),
            kept: Default::default(),
            missing: Default::default(),
            frames: Default::default(),
            stopping: Default::default(),
        })
    }

    /// Take a place for `ticket`'s frame from `sender`, or say what to wait on
    /// until one is free.
    fn take(
        self: &Arc<Self>,
        ticket: &Ticket,
        sender: &str,
        wait: Wait,
    ) -> Result<Place, Arc<Notify>> {
        let limits = &self.limits;
        let mut accounts = lock(&self.accounts);
        accounts.entry(ticket.account.clone()).or_default();
        let sharing = accounts
            .iter()
            .filter(|(name, a)| **name == ticket.account || a.taken != [0, 0])
            .count();
        let account = accounts.entry(ticket.account.clone()).or_default();
        let places = limits.places.min(limits.all_places / sharing).max(1);
        let bytes = limits.bytes.min(limits.all_bytes / sharing);
        let of_sender = account.by_sender.get(sender).copied().unwrap_or(0);
        let fits = account.taken == [0, 0]
            || (account.taken[wait as usize] < places
                && account.bytes + ticket.bytes <= bytes
                && (wait == Wait::Ahead || of_sender < ticket.per_sender));
        if !fits {
            return Err(account.freed.clone());
        }
        account.taken[wait as usize] += 1;
        account.bytes += ticket.bytes;
        *account.by_sender.entry(sender.into()).or_default() += 1;
        Ok(Place {
            all: self.clone(),
            account: ticket.account.clone(),
            sender: sender.into(),
            bytes: ticket.bytes,
            wait,
        })
    }

    /// How long a frame of `account` may wait, from when it left.
    fn patience(&self, account: &str) -> Duration {
        let (limits, accounts) = (&self.limits, lock(&self.accounts));
        let of_all: usize = accounts.values().flat_map(|a| a.taken).sum();
        let bytes: usize = accounts.values().map(|a| a.bytes).sum();
        let crowded = accounts
            .get(account)
            .is_some_and(|a| a.taken[Wait::Document as usize] > limits.places / 2);
        if crowded || of_all > limits.all_places || bytes > limits.all_bytes {
            limits.hurried
        } else {
            limits.patient
        }
    }

    fn line(&self, account: &str, name: &str) -> Arc<Line<()>> {
        let mut accounts = lock(&self.accounts);
        let account = accounts.entry(account.into()).or_default();
        let held = account.lines.get(name).and_then(Weak::upgrade);
        held.unwrap_or_else(|| {
            let line = Arc::new(Line::new(()));
            account.lines.insert(name.into(), Arc::downgrade(&line));
            line
        })
    }

    /// The running look-up of `did` for an account, or a new one that does
    /// `work`. One of the connection's `own` DIDs takes no turn at its domain,
    /// so that no flood of other look-ups keeps it from being resolved.
    fn look_up(
        self: &Arc<Self>,
        account_name: &str,
        did: &str,
        own: bool,
        work: Work,
    ) -> watch::Receiver<Option<Found>> {
        let limits = self.limits;
        let mut accounts = lock(&self.accounts);
        let account = accounts.entry(account_name.into()).or_default();
        if let Some(running) = account.running.get(did)
            && !running.task.is_finished()
        {
            return running.found.subscribe();
        }
        // Every waiting frame waits for one look-up, so one past the number
        // of places is running for the cache only.
        if account.running.len() >= limits.places {
            let unwanted = account
                .running
                .iter()
                .filter(|(_, r)| r.found.receiver_count() == 0)
                .min_by_key(|(_, r)| r.since)
                .map(|(did, _)| did.clone());
            unwanted.and_then(|did| account.running.remove(&did));
        }
        let turn = (!own).then(|| {
            let turns = account.domains.entry(domain(did));
            turns
                .or_insert_with(|| Arc::new(Semaphore::new(limits.per_domain)))
                .clone()
        });
        let tx = Arc::new(watch::Sender::new(None));
        let (running, found) = (tx.clone(), tx.subscribe());
        let all = self.clone();
        let (name, wanted) = (account_name.to_string(), did.to_string());
        let task = tokio::spawn(async move {
            let _turn = match turn {
                Some(turns) => match timeout(limits.domain_wait, turns.acquire_owned()).await {
                    Ok(Ok(turn)) => Some(turn),
                    _ => {
                        tx.send_replace(Some(Err("too many look-ups at its domain".into())));
                        return all.ended(&name, &wanted);
                    }
                },
                None => None,
            };
            let found = within(limits.patient, work).await;
            tx.send_replace(Some(found.map(Arc::new)));
            all.ended(&name, &wanted);
        });
        account.running.insert(
            did.into(),
            Running {
                since: Instant::now(),
                found: running,
                task: AbortOnDropHandle::new(task),
            },
        );
        found
    }

    /// Look `dids` up for `account`, as many at once as it has places, within
    /// the time given by [`hurried`]. The slow ones run on for the cache.
    pub(crate) async fn prepare(
        self: &Arc<Self>,
        resolver: &DIDCacheClient,
        account: &str,
        dids: impl IntoIterator<Item = String>,
    ) {
        let looked_up = futures_util::stream::iter(dids)
            .filter(|did| std::future::ready(!at_hand(resolver, did)))
            .map(|did| {
                let mut found = self.look_up(account, &did, false, resolve(resolver, &did));
                async move { found.wait_for(Option::is_some).await.is_ok() }
            })
            .buffer_unordered(self.limits.places)
            .count();
        let _ = before_deadline(looked_up).await;
    }

    /// `items` in rounds, none with more look-ups at one domain than may run
    /// at a time.
    pub(crate) fn rounds<T>(&self, items: Vec<T>, did: impl Fn(&T) -> &str) -> Vec<Vec<T>> {
        let mut seen: HashMap<String, usize> = HashMap::new();
        let mut rounds: Vec<Vec<T>> = Vec::new();
        for item in items {
            let n = seen.entry(domain(did(&item))).or_default();
            let round = *n / self.limits.per_domain;
            *n += 1;
            if rounds.len() <= round {
                rounds.resize_with(round + 1, Vec::new);
            }
            rounds[round].push(item);
        }
        rounds
    }

    /// Run the handling of a relayed message, whose look-ups get
    /// [`Limits::relayed`] in all. What they find is kept for its next attempt.
    ///
    /// A look-up that did not end in time is never a final answer: whatever
    /// the refusal, it then asks for another attempt.
    pub(crate) async fn relayed<T>(
        self: &Arc<Self>,
        session_id: &str,
        message: impl Future<Output = Result<T, MediatorError>>,
    ) -> Result<T, MediatorError> {
        let by = Instant::now() + self.limits.relayed;
        let relayed = Arc::new(Relayed {
            all: self.clone(),
            unfinished: AtomicUsize::new(0),
        });
        let handled = RELAYED
            .scope(relayed.clone(), DEADLINE.scope(by, message))
            .await;
        match handled {
            Err(refusal)
                if relayed.unfinished.load(Ordering::Relaxed) > 0 && !is_temporary(&refusal) =>
            {
                Err(MediatorError::problem_with_log(
                    error_codes::DID_RESOLVE_ERROR,
                    session_id,
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "did.resolve",
                    "A DID couldn't be resolved in time; try again later",
                    vec![],
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!(
                        "A DID couldn't be resolved in time; without it: {}",
                        refusal.log_text()
                    ),
                ))
            }
            handled => handled,
        }
    }

    /// Keep `document` for a while. With no room left, the oldest of the domain
    /// that takes the most gives way, so that no domain drives out the others'.
    fn keep(&self, did: &str, document: &Document) {
        lock(&self.missing).remove(account_did(did).as_ref());
        let limits = &self.limits;
        let bytes = serde_json::to_vec(document).map_or(usize::MAX, |json| json.len());
        let bytes = bytes.max(limits.kept_least);
        if bytes > limits.kept_bytes {
            return;
        }
        let mut kept = lock(&self.kept);
        kept.retain(|_, k| k.since.elapsed() < limits.kept_for);
        kept.remove(did);
        while kept.values().map(|k| k.bytes).sum::<usize>() + bytes > limits.kept_bytes {
            let mut taken: HashMap<String, usize> = HashMap::new();
            for (did, k) in kept.iter() {
                *taken.entry(domain(did)).or_default() += k.bytes;
            }
            let most = taken.values().copied().max();
            let oldest = kept
                .iter()
                .filter(|(did, _)| taken.get(&domain(did)).copied() == most)
                .min_by_key(|(_, k)| k.since)
                .map(|(did, _)| did.clone());
            let Some(oldest) = oldest else { return };
            kept.remove(&oldest);
        }
        let entry = Kept {
            document: document.clone(),
            since: Instant::now(),
            bytes,
        };
        kept.insert(did.into(), entry);
    }

    /// Whether the document of `did` is known not to come.
    #[cfg(feature = "didcomm")]
    pub(crate) fn is_missing(&self, did: &str) -> bool {
        let missing = lock(&self.missing);
        let since = missing.get(account_did(did).as_ref());
        since.is_some_and(|since| since.elapsed() < self.limits.missing_for)
    }

    /// Remember that the document of `did` did not come, until one does.
    #[cfg(feature = "didcomm")]
    pub(crate) fn is_now_missing(&self, did: &str) {
        let limits = &self.limits;
        let mut missing = lock(&self.missing);
        missing.retain(|_, since| since.elapsed() < limits.missing_for);
        if missing.len() >= limits.missing_most {
            let oldest = missing.iter().min_by_key(|(_, since)| **since);
            let oldest = oldest.map(|(did, _)| did.clone());
            oldest.and_then(|did| missing.remove(&did));
        }
        missing.insert(account_did(did).to_string(), Instant::now());
    }

    fn kept(&self, did: &str) -> Option<Document> {
        let kept = lock(&self.kept);
        let found = kept.get(did)?;
        (found.since.elapsed() < self.limits.kept_for).then(|| found.document.clone())
    }

    fn ended(&self, account: &str, did: &str) {
        if let Some(held) = lock(&self.accounts).get_mut(account) {
            held.running.remove(did);
        }
        self.tidy(account);
    }

    /// Forget what nothing uses any more.
    fn tidy(&self, name: &str) {
        let mut accounts = lock(&self.accounts);
        let Some(account) = accounts.get_mut(name) else {
            return;
        };
        account.lines.retain(|_, line| line.strong_count() > 0);
        account.domains.retain(|_, t| Arc::strong_count(t) > 1);
        if account.taken == [0, 0] && account.lines.is_empty() && account.running.is_empty() {
            accounts.remove(name);
        }
    }

    /// Wait for frames still being handled when the mediator stops.
    pub(crate) async fn finish(&self) {
        self.frames.close();
        let _ = timeout(
            self.limits.hurried + self.limits.stand_still,
            self.frames.wait(),
        )
        .await;
    }
}

/// How long a connection has stood still (see [`Limits`]).
#[derive(Default)]
pub(crate) struct StoodStill {
    in_row: Duration,
    total: Duration,
    /// When a frame last made it wait.
    last: Option<Instant>,
}

impl StoodStill {
    /// How much longer the connection may stand still now.
    fn left(&mut self, limits: &Limits) -> Duration {
        if self
            .last
            .is_some_and(|last| last.elapsed() >= limits.recovery)
        {
            *self = Self::default();
        }
        let total = limits.stand_still_total.saturating_sub(self.total);
        limits.stand_still.saturating_sub(self.in_row).min(total)
    }

    fn add(&mut self, stood: Duration) {
        self.in_row += stood;
        self.total += stood;
        self.last = Some(Instant::now());
    }
}

/// What a connection's loop has waited for.
#[derive(Default)]
pub(crate) struct LoopWaits {
    places: StoodStill,
    senders: StoodStill,
    /// Senders whose document did not come in time, and when that was.
    refused: HashMap<String, Instant>,
}

/// One frame of a client's websocket, while it is handled.
pub(crate) struct Ticket {
    lookups: Arc<Lookups>,
    /// The connection's account, by the hash of its DID.
    account: String,
    /// The connection's own DID and the mediator's.
    own: [String; 2],
    bytes: usize,
    per_sender: usize,
    waits: Arc<Mutex<LoopWaits>>,
    progress: Mutex<Progress>,
}

#[derive(Default)]
struct Progress {
    /// Told when the frame leaves; gone once it has, or may not.
    leave: Option<oneshot::Sender<()>>,
    left_at: Option<Instant>,
    place: Option<Place>,
    /// The line of its sender and recipient, once the recipient is known.
    line: Option<OwnedMutexGuard<()>>,
    /// Whom it is from: the connection's account, or a mux member's.
    sender: String,
    recipient_known: bool,
}

tokio::task_local! {
    static TICKET: Arc<Ticket>;
    /// By when the look-ups of a relayed message or a mux request must be done.
    static DEADLINE: Instant;
    static RELAYED: Arc<Relayed>;
}

/// A relayed message, while it is handled.
struct Relayed {
    /// Where the documents found for it are kept.
    all: Arc<Lookups>,
    /// How many of its look-ups did not end in time.
    unfinished: AtomicUsize,
}

impl Ticket {
    /// Whether the frame's own part was in order, so that its recipient was
    /// looked at.
    #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
    pub(crate) fn recipient_known(&self) -> bool {
        lock(&self.progress).recipient_known
    }

    /// A ticket for a frame of `bytes` on a connection of `account`, whose
    /// `own` DIDs are its own and the mediator's; and the signal that the
    /// frame has left.
    pub(crate) fn new(
        lookups: &Arc<Lookups>,
        account: &str,
        own: [&str; 2],
        bytes: usize,
        is_mux: bool,
        waits: &Arc<Mutex<LoopWaits>>,
    ) -> (Arc<Self>, oneshot::Receiver<()>) {
        let (leave, left) = oneshot::channel();
        let limits = &lookups.limits;
        let per_sender = if is_mux {
            limits.member_places
        } else {
            limits.places
        };
        let ticket = Self {
            lookups: lookups.clone(),
            account: account.into(),
            own: own.map(Into::into),
            bytes,
            per_sender,
            waits: waits.clone(),
            progress: Mutex::new(Progress {
                leave: Some(leave),
                ..Default::default()
            }),
        };
        (Arc::new(ticket), left)
    }

    fn is_own(&self, did: &str) -> bool {
        self.own.iter().any(|own| own == did)
    }

    pub(crate) async fn run<F: Future>(self: &Arc<Self>, frame: F) -> F::Output {
        TICKET.scope(self.clone(), frame).await
    }

    /// Take a place, unless the frame has one that will do.
    fn take(&self, wait: Wait) -> Result<(), Arc<Notify>> {
        let mut progress = lock(&self.progress);
        let held = progress.place.as_ref().map(|p| p.wait);
        if held.is_none_or(|held| held != wait && wait == Wait::Document) {
            let place = self.lookups.take(self, &progress.sender, wait)?;
            progress.place = Some(place);
        }
        progress.left_at.get_or_insert_with(Instant::now);
        if let Some(leave) = progress.leave.take() {
            let _ = leave.send(());
        }
        Ok(())
    }

    /// Leave the connection's loop with a place, waiting for one as long as
    /// the connection may stand still. `false` if there is none.
    async fn leave(&self, wait: Wait) -> bool {
        let started = Instant::now();
        let mut still = lock(&self.waits).places.left(&self.lookups.limits);
        // One that has left already holds up nobody.
        let gone = lock(&self.progress).left_at.is_some();
        if gone {
            still = self.lookups.limits.stand_still;
        }
        let got = loop {
            let Err(freed) = self.take(wait) else {
                break true;
            };
            let freed = freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            // Again, now that a place given back is not missed.
            if self.take(wait).is_ok() {
                break true;
            }
            if timeout_at(started + still, freed).await.is_err() {
                break false;
            }
        };
        if !gone {
            let stood = &mut lock(&self.waits).places;
            match (got, started.elapsed()) {
                (true, waited) if waited < Duration::from_millis(1) => {
                    stood.in_row = Duration::ZERO
                }
                (_, waited) => stood.add(waited),
            }
        }
        got
    }

    /// Stand in the line `name` until the frames ahead have ended. `None` if
    /// there is no place to wait in.
    async fn stand_in(&self, name: &str) -> Option<OwnedMutexGuard<()>> {
        let line = self.lookups.line(&self.account, name).lock_owned();
        tokio::pin!(line);
        // In line before the connection reads the next frame.
        if let std::task::Poll::Ready(ahead_of_all) = futures_util::poll!(line.as_mut()) {
            return Some(ahead_of_all);
        }
        if !self.leave(Wait::Ahead).await {
            return None;
        }
        Some(line.await)
    }

    /// Look up the sender of a frame, in the connection's loop. The name is
    /// only claimed so far, so any DID but the connection's own gets little
    /// time. If its document does not come, the next frames in its name are
    /// refused at once, until it is cached or [`Limits::recovery`] has passed.
    async fn look_up_sender(&self, did: &str, work: Work) -> Found {
        let limits = &self.lookups.limits;
        let own = self.is_own(did);
        let late = || Err("the sender's DID document is not at hand".into());
        let time = if own {
            limits.hurried
        } else {
            let waits = &mut *lock(&self.waits);
            waits.refused.retain(|_, at| at.elapsed() < limits.recovery);
            if waits.refused.contains_key(did) {
                return late();
            }
            waits.senders.left(limits)
        };
        // Started even with no time left: it fills the cache.
        let mut found = self.lookups.look_up(&self.account, did, own, work);
        let started = Instant::now();
        let found = match timeout(time, found.wait_for(Option::is_some)).await {
            Ok(Ok(found)) => found.clone().unwrap_or_else(late),
            _ => late(),
        };
        if !own {
            let waits = &mut *lock(&self.waits);
            if !time.is_zero() {
                waits.senders.add(started.elapsed());
                // Each such wait is short by itself; only their sum counts.
                waits.senders.in_row = Duration::ZERO;
            }
            if found.is_err() {
                if waits.refused.len() >= limits.refused_senders {
                    let oldest = waits.refused.iter().min_by_key(|(_, at)| **at);
                    let oldest = oldest.map(|(did, _)| did.clone());
                    oldest.and_then(|did| waits.refused.remove(&did));
                }
                waits.refused.insert(did.into(), Instant::now());
            }
        }
        found
    }

    async fn look_up(&self, did: &str, work: Work) -> Found {
        if !lock(&self.progress).recipient_known {
            return self.look_up_sender(did, work).await;
        }
        if !self.leave(Wait::Document).await {
            return Err("too many messages are waiting for a DID document".into());
        }
        let lookups = &self.lookups;
        let left_at = lock(&self.progress).left_at.unwrap_or_else(Instant::now);
        // Its time went by behind the frames ahead.
        if left_at.elapsed() >= lookups.patience(&self.account) {
            return Err("the look-up took too long".into());
        }
        let mut found = lookups.look_up(&self.account, did, false, work);
        let stop = async {
            lookups.stop.cancelled().await;
            sleep_until(*lookups.stopping.get_or_init(Instant::now) + lookups.limits.hurried).await;
        };
        // Asked again and again: the time shrinks while places fill up.
        let give_up = async {
            while left_at.elapsed() < lookups.patience(&self.account) {
                tokio::time::sleep(lookups.limits.stand_still / 10).await;
            }
        };
        tokio::select! {
            biased;
            done = found.wait_for(Option::is_some) => match done.as_deref() {
                Ok(Some(found)) => found.clone(),
                _ => Err("the look-up was ended".into()),
            },
            () = give_up => Err("the look-up took too long".into()),
            () = stop => Err("the mediator is stopping".into()),
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        // The line before the tidying: it forgets those nobody stands in.
        *lock(&self.progress) = Progress::default();
        self.lookups.tidy(&self.account);
    }
}

fn ticket() -> Option<Arc<Ticket>> {
    TICKET.try_with(Arc::clone).ok()
}

/// The message being handled is from the account `sender`, for `recipient`, both
/// DID hashes. Waits for the messages between the two that are ahead of
/// it.
pub(crate) async fn for_recipient(sender: &str, recipient: &str) {
    let Some(ticket) = ticket() else { return };
    {
        let mut progress = lock(&ticket.progress);
        if progress.recipient_known {
            return;
        }
        progress.recipient_known = true;
        progress.sender = sender.into();
    }
    let name = format!("{sender} {recipient}");
    let line = ticket.stand_in(&name).await;
    lock(&ticket.progress).line = line;
}

/// Whether the frame being handled had to wait, so that what was read before
/// may have changed.
pub(crate) fn waited() -> bool {
    ticket().is_some_and(|t| lock(&t.progress).left_at.is_some())
}

/// Run the handling of a mux request about members, whose look-ups get
/// [`Limits::hurried`] in all.
pub(crate) async fn hurried<F: Future>(message: F) -> F::Output {
    DEADLINE
        .scope(Instant::now() + LIMITS.hurried, message)
        .await
}

/// `work`, unless the time given by [`hurried`] ends first. It is then dropped.
pub(crate) async fn before_deadline<T>(work: impl Future<Output = T>) -> Option<T> {
    match DEADLINE.try_with(|by| *by) {
        Ok(by) => timeout_at(by, work).await.ok(),
        Err(_) => Some(work.await),
    }
}

async fn within<T, E: ToString>(
    limit: Duration,
    work: impl Future<Output = Result<T, E>>,
) -> Result<T, String> {
    match timeout(limit, work).await {
        Ok(done) => done.map_err(|e| e.to_string()),
        Err(_) => Err("the look-up took too long".into()),
    }
}

/// Whether `did`'s document needs no look-up.
pub(crate) fn at_hand(resolver: &DIDCacheClient, did: &str) -> bool {
    // did:key and did:peer documents are made from the DID itself.
    did.starts_with("did:key:") || did.starts_with("did:peer:") || {
        let key = DIDCacheClient::hash_did(&account_did(did));
        resolver.get_cache().contains_key(&key)
    }
}

fn resolve(resolver: &DIDCacheClient, did: &str) -> Work {
    let (resolver, did) = (resolver.clone(), did.to_string());
    Box::pin(async move {
        let found = resolver.resolve(&did).await;
        found.map(|f| f.doc).map_err(|e| e.to_string())
    })
}

/// The document of `did`, and whether it was looked up just now rather than
/// found in the cache or among those kept.
pub(crate) async fn document(
    resolver: &DIDCacheClient,
    did: &str,
) -> Result<(Document, bool), String> {
    if at_hand(resolver, did) {
        let found = resolver.resolve(did).await.map_err(|e| e.to_string())?;
        let fresh = !found.cache_hit;
        return Ok((found.doc, fresh));
    }
    if let Some(ticket) = ticket() {
        let found = ticket.look_up(did, resolve(resolver, did)).await?;
        let found = Arc::unwrap_or_clone(found);
        offer(resolver, did, &found).await;
        return Ok((found, true));
    }
    let keep = RELAYED.try_with(|relayed| relayed.all.clone()).ok();
    if let Some(kept) = keep.as_ref().and_then(|keep| keep.kept(did)) {
        offer(resolver, did, &kept).await;
        return Ok((kept, false));
    }
    let (look_up, named) = (resolve(resolver, did), did.to_string());
    let look_up = async move {
        let found = look_up.await?;
        if let Some(keep) = keep {
            keep.keep(&named, &found);
        }
        Ok::<_, String>(found)
    };
    let found = in_time(did, look_up).await?;
    offer(resolver, did, &found).await;
    Ok((found, true))
}

/// Cache `document` once more if it is not in the cache, for code that is about
/// to ask the resolver again.
async fn offer(resolver: &DIDCacheClient, did: &str, document: &Document) {
    if !at_hand(resolver, did) {
        let key = DIDCacheClient::hash_did(&account_did(did));
        resolver.get_cache().insert(key, document.clone()).await;
    }
}

/// Resolve `did` again: a cached document may be out of date. For a relayed
/// message a document fetched is kept. `running`, if any, marks a look-up
/// forced past the cache, and is dropped when that ends.
pub(crate) async fn again<R: Send + 'static>(
    resolver: &DIDCacheClient,
    did: &str,
    running: Option<R>,
) -> Result<ResolveResponse, String> {
    let relayed = RELAYED.try_with(Arc::clone).ok();
    let (resolver, named) = (resolver.clone(), did.to_string());
    let look_up = async move {
        let found = resolver.resolve(&named).await?;
        if let Some(relayed) = relayed
            && (running.is_some() || !found.cache_hit)
        {
            relayed.all.keep(&named, &found.doc);
        }
        drop(running);
        Ok::<_, DIDCacheError>(found)
    };
    in_time(did, look_up).await
}

/// A look-up for the message being handled did not end in time, so nothing can
/// be held against the message yet (see [`Lookups::relayed`]).
pub(crate) fn unfinished() {
    let _ = RELAYED.try_with(|relayed| relayed.unfinished.fetch_add(1, Ordering::Relaxed));
}

/// How many look-ups of the relayed message being handled did not end in time.
/// 0 for any other message.
#[cfg(feature = "didcomm")]
pub(crate) fn late() -> usize {
    let late = RELAYED.try_with(|relayed| relayed.unfinished.load(Ordering::Relaxed));
    late.unwrap_or(0)
}

/// Seconds in one of the slots [`held_long_enough`] counts in.
#[cfg(feature = "didcomm")]
const SLOT: u64 = 10;

/// Whether the relayed message `key` was first held for a document more than
/// two slots ago (20 to 30 s, as long as the resolver gives a slow host).
///
/// The first attempt is recorded in the store, since the next one may reach
/// another instance of this mediator. The store only tells whether a slot is
/// the recorded one, so the last three are tried.
#[cfg(feature = "didcomm")]
pub(crate) async fn held_long_enough(
    store: &dyn MediatorStore,
    key: &str,
    now: u64,
) -> Result<bool, MediatorError> {
    // Longer than the attempts of one message take in the default settings.
    let until = now + 100;
    for back in 0..=2 {
        let slot = (now / SLOT).saturating_sub(back).to_string();
        let claim = store.trust_task_claim(key, &slot, until, now).await?;
        if claim != TrustTaskClaim::Conflict {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether a refusal asks the sending mediator to try again. All versions
/// take these statuses so, and all others from 400 to 499 as final.
fn is_temporary(refusal: &MediatorError) -> bool {
    match refusal {
        MediatorError::MediatorError(.., status, _) => {
            matches!(status, 408 | 425 | 429) || !(400..500).contains(status)
        }
        _ => false,
    }
}

/// Run `look_up` of `did` for the message being handled, which waits for it no
/// longer than it may; the look-up runs on for the cache. For a second look-up
/// of a cached document; [`document`] is the way to all others.
pub(crate) async fn in_time<T, E>(
    did: &str,
    look_up: impl Future<Output = Result<T, E>> + Send + 'static,
) -> Result<T, String>
where
    T: Send + 'static,
    E: ToString + Send + 'static,
{
    let limit = match (ticket(), DEADLINE.try_with(|by| *by)) {
        (_, Ok(by)) => by.saturating_duration_since(Instant::now()),
        (Some(t), _) if t.is_own(did) => LIMITS.hurried,
        (Some(_), _) => LIMITS.stand_still,
        (None, Err(_)) => LIMITS.patient,
    };
    match timeout(limit, tokio::spawn(look_up)).await {
        Ok(Ok(done)) => done.map_err(|e| e.to_string()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => {
            unfinished();
            Err("the look-up took too long".into())
        }
    }
}

/// The domain a look-up of `did` counts towards: the last two labels of its
/// host, one for all IP addresses, and the method for a DID without a host.
fn domain(did: &str) -> String {
    let mut parts = did.split(':').skip(1);
    let method = parts.next().unwrap_or_default();
    let host = match method {
        "web" | "webs" => parts.next(),
        "webvh" => parts.nth(1),
        _ => None,
    };
    let Some(host) = host.and_then(|h| h.split(['/', '?', '#']).next()) else {
        return method.into();
    };
    let host = host.to_ascii_lowercase().replace("%3a", ":");
    let is_ip = |h: &str| h.trim_matches(['[', ']']).parse::<IpAddr>().is_ok();
    let name = host
        .rsplit_once(':')
        .map_or(host.as_str(), |(name, _)| name);
    // An IPv4 address can also be written as numbers `IpAddr` does not read.
    let last = name.rsplit('.').next().unwrap_or_default();
    if is_ip(&host) || is_ip(name) || last.starts_with(|c: char| c.is_ascii_digit()) {
        return "an IP address".into();
    }
    let labels: Vec<&str> = name.trim_end_matches('.').rsplit('.').take(2).collect();
    labels.into_iter().rev().collect::<Vec<_>>().join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "did:web:me.example";
    const SECOND: Duration = Duration::from_secs(1);

    fn all(limits: Limits) -> Arc<Lookups> {
        Lookups::with_limits(limits, CancellationToken::new())
    }

    struct Connection {
        all: Arc<Lookups>,
        account: &'static str,
        waits: Arc<Mutex<LoopWaits>>,
        is_mux: bool,
    }

    impl Connection {
        fn new(all: &Arc<Lookups>, account: &'static str) -> Self {
            Self {
                all: all.clone(),
                account,
                waits: Default::default(),
                is_mux: false,
            }
        }

        fn ticket(&self, bytes: usize) -> (Arc<Ticket>, oneshot::Receiver<()>) {
            let own = [ME, "did:web:mediator.example"];
            Ticket::new(
                &self.all,
                self.account,
                own,
                bytes,
                self.is_mux,
                &self.waits,
            )
        }

        /// As the connection's loop does: run `frame` until it has ended or
        /// left, and then in a task. How long the loop was held up, and the
        /// frame's end.
        async fn frame<T: Send + 'static>(
            &self,
            bytes: usize,
            frame: impl Future<Output = T> + Send + 'static,
        ) -> (Duration, tokio::task::JoinHandle<T>) {
            let started = Instant::now();
            let (ticket, left) = self.ticket(bytes);
            let mut handling = Box::pin(async move { ticket.run(frame).await });
            let ended = tokio::select! {
                biased;
                done = &mut handling => tokio::spawn(async move { done }),
                _ = left => tokio::spawn(handling),
            };
            (started.elapsed(), ended)
        }

        /// A frame from `sender` to `recipient`, whose document takes `time`.
        async fn forward(
            &self,
            sender: &'static str,
            recipient: String,
            time: Duration,
        ) -> (Duration, tokio::task::JoinHandle<Result<(), String>>) {
            self.frame(1, async move {
                for_recipient(sender, &recipient).await;
                find(&recipient, time).await
            })
            .await
        }
    }

    /// Look `did` up as [`document`] does when it is not cached.
    async fn find(did: &str, time: Duration) -> Result<(), String> {
        let ticket = ticket().expect("under a ticket");
        ticket.look_up(did, takes(did, time)).await.map(drop)
    }

    fn takes(did: &str, time: Duration) -> Work {
        let did = did.to_string();
        Box::pin(async move {
            tokio::time::sleep(time).await;
            Document::new(&did).map_err(|e| e.to_string())
        })
    }

    const SILENT: Duration = Duration::from_secs(3600);

    /// The `n`th DID at a domain.
    fn at(domain: usize, n: usize) -> String {
        format!("did:web:h.d{domain}:{n}")
    }

    /// A steady flood of slow look-ups while everything is full: the loop is
    /// held up at most 1 s in a row and 5 s in a minute.
    #[tokio::test(start_paused = true)]
    async fn a_steady_flood_holds_the_loop_up_for_moments() {
        let connection = Connection::new(&all(LIMITS), "a");
        let started = Instant::now();
        let (mut held_up, mut n) = (Duration::ZERO, 0);
        while started.elapsed() < 60 * SECOND {
            let (stood, _) = connection.forward("me", at(n % 8, n), SILENT).await;
            assert!(stood <= SECOND, "{stood:?} in a row");
            held_up += stood;
            n += 1;
            tokio::time::sleep(SECOND / 20).await;
        }
        assert!(n > 600, "{n} frames");
        assert!(held_up <= 5 * SECOND + SECOND / 10, "{held_up:?} in all");
        // Frames that need no look-up pass meanwhile.
        let (stood, done) = connection
            .frame(1, async { for_recipient("me", "known").await })
            .await;
        assert_eq!(stood, Duration::ZERO);
        done.await.unwrap();
    }

    /// A relayed message is refused for good only on what was looked up: while
    /// a look-up has not ended, any refusal asks for another attempt.
    #[tokio::test(start_paused = true)]
    async fn an_unfinished_look_up_is_no_final_answer() {
        let all = all(LIMITS);
        let attempt = async |time: Duration, status: StatusCode| {
            let handled = all.relayed("s", async {
                let _ = in_time("did:web:h.example", async move {
                    tokio::time::sleep(time).await;
                    Ok::<_, String>(())
                })
                .await;
                Err::<(), _>(MediatorError::problem(
                    error_codes::MESSAGE_UNPACK_FAILED,
                    "s",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.unpack",
                    "",
                    vec![],
                    status,
                ))
            });
            match handled.await {
                Err(MediatorError::MediatorError(code, _, _, _, status, _)) => (code, status),
                other => panic!("{other:?}"),
            }
        };
        let (final_code, late) = (
            error_codes::MESSAGE_UNPACK_FAILED,
            error_codes::DID_RESOLVE_ERROR,
        );
        let forbidden = StatusCode::FORBIDDEN;
        assert_eq!(attempt(SECOND / 2, forbidden).await, (final_code, 403));
        assert_eq!(attempt(SILENT, forbidden).await, (late, 503));
        // Already temporary: the reason stays.
        let busy = StatusCode::SERVICE_UNAVAILABLE;
        assert_eq!(attempt(SILENT, busy).await, (final_code, 503));
    }

    /// A message held for a document is let go at its fifth attempt, whichever
    /// instance of the mediator each one reaches.
    #[cfg(all(feature = "didcomm", feature = "memory-backend"))]
    #[tokio::test]
    async fn a_message_is_held_for_a_while() {
        let shared = crate::store::MemoryStore::new();
        for start in 1_000_000..1_000_010 {
            let key = start.to_string();
            for (after, let_go) in [(0, false), (3, false), (8, false), (17, false), (34, true)] {
                let held = held_long_enough(&shared, &key, start + after).await;
                assert_eq!(held.unwrap(), let_go, "{start} + {after}");
            }
        }
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test(start_paused = true)]
    async fn a_missing_document_is_remembered_until_found() {
        let all = all(Limits {
            missing_most: 2,
            ..LIMITS
        });
        let did = "did:web:h.example";
        assert!(!all.is_missing(did));
        all.is_now_missing(did);
        assert!(all.is_missing(did));
        all.keep(did, &Document::new(did).unwrap());
        assert!(!all.is_missing(did));
        for n in 0..3 {
            all.is_now_missing(&at(1, n));
            tokio::time::advance(SECOND).await;
        }
        assert!(!all.is_missing(&at(1, 0)) && all.is_missing(&at(1, 1)));
        tokio::time::advance(LIMITS.missing_for).await;
        assert!(!all.is_missing(&at(1, 2)));
    }

    /// Documents are kept for their time and within their room, and one domain
    /// with many does not drive out another's.
    #[tokio::test(start_paused = true)]
    async fn documents_are_kept_for_a_while() {
        let all = all(LIMITS);
        let keep = |did: &str| all.keep(did, &Document::new(did).unwrap());
        keep("did:web:other.example");
        for n in 0..2000 {
            keep(&at(1, n));
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        let most = LIMITS.kept_bytes / LIMITS.kept_least;
        assert_eq!(lock(&all.kept).len(), most);
        assert!(all.kept("did:web:other.example").is_some());
        assert!(all.kept(&at(1, 1999)).is_some());
        assert!(all.kept(&at(1, 0)).is_none());
        tokio::time::advance(LIMITS.kept_for).await;
        assert!(all.kept(&at(1, 1999)).is_none());
        keep("did:web:new.example");
        assert_eq!(lock(&all.kept).len(), 1);
    }

    /// Recipients that share a healthy host all pass, even right after a
    /// restart; a ninth look-up at a silent one fails after its second.
    #[tokio::test(start_paused = true)]
    async fn one_domain_has_eight_turns() {
        let connection = Connection::new(&all(LIMITS), "a");
        let mut healthy = vec![];
        for n in 0..32 {
            healthy.push(connection.forward("me", at(1, n), SECOND / 10).await.1);
        }
        for done in healthy {
            assert_eq!(done.await.unwrap(), Ok(()));
        }

        let mut silent = vec![];
        for n in 0..9 {
            silent.push(connection.forward("me", at(2, n), SILENT).await.1);
        }
        let started = Instant::now();
        assert!(silent.pop().unwrap().await.unwrap().is_err());
        assert_eq!(started.elapsed().as_secs(), 1);
        let other = connection.forward("me", at(3, 0), SECOND).await.1;
        assert_eq!(other.await.unwrap(), Ok(()), "another domain is free");
    }

    /// Accounts with full shares leave room for another one.
    #[tokio::test(start_paused = true)]
    async fn no_account_uses_up_the_others_share() {
        let all = all(LIMITS);
        let names: Vec<&'static str> = (0..16).map(|n| &*format!("full{n}").leak()).collect();
        for name in names {
            let connection = Connection::new(&all, name);
            for n in 0..8 {
                let recipient = at(n, n);
                let waiting = async move {
                    for_recipient("me", &recipient).await;
                    find(&recipient, SILENT).await
                };
                assert!(connection.frame(1 << 20, waiting).await.0 <= SECOND);
            }
        }
        let another = Connection::new(&all, "another");
        for n in 0..4 {
            let (stood, done) = another.forward("me", at(n, n), SECOND).await;
            assert_eq!(stood, Duration::ZERO);
            assert_eq!(done.await.unwrap(), Ok(()));
        }
    }

    /// One member of a mux connection takes at most half the places.
    #[tokio::test(start_paused = true)]
    async fn one_member_leaves_places_for_the_others() {
        let mut connection = Connection::new(&all(LIMITS), "a");
        connection.is_mux = true;
        for n in 0..16 {
            let (stood, _) = connection.forward("member", at(n % 4, n), SILENT).await;
            assert_eq!(stood, Duration::ZERO, "place {n}");
        }
        assert_eq!(
            connection.forward("member", at(5, 0), SILENT).await.0,
            SECOND
        );
        let (stood, done) = connection.forward("another", at(6, 0), SECOND).await;
        assert_eq!(stood, Duration::ZERO);
        assert_eq!(done.await.unwrap(), Ok(()));
    }

    /// Frames to one recipient keep their order, share its look-up and end
    /// with it; frames to others go ahead.
    #[tokio::test(start_paused = true)]
    async fn a_line_keeps_order_and_ends_together() {
        let connection = Connection::new(&all(LIMITS), "a");
        let (started, order) = (Instant::now(), Arc::new(Mutex::new(vec![])));
        let looked_up = Arc::new(AtomicUsize::new(0));
        let mut frames = vec![];
        for n in 0..20 {
            let (order, looked_up) = (order.clone(), looked_up.clone());
            let frame = async move {
                for_recipient("me", "slow").await;
                let work = Box::pin(async move {
                    looked_up.fetch_add(1, Ordering::SeqCst);
                    std::future::pending().await
                });
                let found = ticket()
                    .unwrap()
                    .look_up("did:web:slow.example", work)
                    .await;
                lock(&order).push(n);
                found.is_err()
            };
            frames.push(connection.frame(1, frame).await.1);
        }
        let other = connection.forward("me", at(1, 1), SECOND).await.1;
        assert_eq!(other.await.unwrap(), Ok(()));
        assert_eq!(started.elapsed(), SECOND, "not held up by the line");
        for frame in frames {
            assert!(frame.await.unwrap());
        }
        assert!(started.elapsed() <= 21 * SECOND, "{:?}", started.elapsed());
        assert_eq!(*lock(&order), (0..20).collect::<Vec<_>>());
        assert_eq!(looked_up.load(Ordering::SeqCst), 1);
    }

    /// A frame that needs no look-up still queues behind one that waits, also
    /// from another connection of the account.
    #[tokio::test(start_paused = true)]
    async fn a_ready_frame_queues_behind_a_waiting_one() {
        let all = all(LIMITS);
        let first = Connection::new(&all, "a");
        let slow = first.forward("me", at(1, 1), 3 * SECOND).await.1;
        drop(first);
        let again = Connection::new(&all, "a");
        let started = Instant::now();
        let recipient = at(1, 1);
        let ready = async move { for_recipient("me", &recipient).await };
        let (stood, ready) = again.frame(1, ready).await;
        assert_eq!(stood, Duration::ZERO, "it does not hold the loop up");
        ready.await.unwrap();
        assert_eq!(started.elapsed(), 3 * SECOND);
        assert!(slow.is_finished());
    }

    /// The time a frame may wait shrinks for those waiting already when more
    /// than half the places are taken.
    #[tokio::test(start_paused = true)]
    async fn a_crowd_shortens_the_wait() {
        let connection = Connection::new(&all(LIMITS), "a");
        let started = Instant::now();
        let alone = connection.forward("me", at(1, 1), SILENT).await.1;
        assert!(alone.await.unwrap().is_err());
        assert_eq!(started.elapsed().as_secs(), 20);

        let started = Instant::now();
        let first = connection.forward("me", at(1, 2), SILENT).await.1;
        for n in 0..16 {
            connection.forward("me", at(2 + n % 4, n), SILENT).await;
        }
        assert!(first.await.unwrap().is_err());
        assert_eq!(started.elapsed().as_secs(), 5);
    }

    /// A slow sender other than the connection's own DID costs 1 s, then is
    /// refused at once until its document is there; many of them cost 5 s a
    /// minute. The connection's own DID gets 5 s each time.
    #[tokio::test(start_paused = true)]
    async fn slow_senders_hold_the_loop_up_for_moments() {
        let connection = Connection::new(&all(LIMITS), "a");
        let from = |did: String, time| async move { find(&did, time).await };
        let mut held_up = Duration::ZERO;
        for _ in 0..100 {
            let member = from(at(1, 1), SILENT);
            let (stood, done) = connection.frame(1, member).await;
            assert!(done.await.unwrap().is_err());
            held_up += stood;
        }
        assert_eq!(held_up, SECOND, "one member");
        for n in 2..100 {
            held_up += connection.frame(1, from(at(n, 1), SILENT)).await.0;
        }
        assert_eq!(held_up, 5 * SECOND, "many names");
        assert!(lock(&connection.all.accounts)["a"].running.len() <= LIMITS.places);
        assert!(lock(&connection.waits).refused.len() <= LIMITS.refused_senders);

        let (stood, _) = connection.frame(1, from(ME.into(), 4 * SECOND)).await;
        assert_eq!(stood, 4 * SECOND, "its own DID is never refused at once");
        tokio::time::sleep(61 * SECOND).await;
        let (stood, done) = connection.frame(1, from(at(1, 1), SECOND / 2)).await;
        assert_eq!(done.await.unwrap(), Ok(()), "after a minute");
        assert_eq!(stood, SECOND / 2);
    }

    /// Look-ups that nobody waits for give way to new ones.
    #[tokio::test(start_paused = true)]
    async fn unwanted_look_ups_give_way() {
        let all = all(LIMITS);
        for n in 0..32 {
            drop(all.look_up("a", &at(n, 1), false, takes("x", SILENT)));
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        let kept = all.look_up("a", &at(40, 1), false, takes("x", SILENT));
        let accounts = lock(&all.accounts);
        assert_eq!(accounts["a"].running.len(), 32);
        assert!(!accounts["a"].running.contains_key(&at(0, 1)), "the oldest");
        assert!(accounts["a"].running.contains_key(&at(40, 1)));
        drop(kept);
    }

    /// When the mediator stops, frames end after 5 s and nothing is left.
    #[tokio::test(start_paused = true)]
    async fn stopping_ends_the_wait() {
        let all = all(LIMITS);
        let connection = Connection::new(&all, "a");
        let waiting = connection.forward("me", at(1, 1), SILENT).await.1;
        let started = Instant::now();
        all.stop.cancel();
        assert!(waiting.await.unwrap().is_err());
        assert_eq!(started.elapsed(), 5 * SECOND);
        tokio::time::sleep(LIMITS.patient).await;
        assert!(lock(&all.accounts).is_empty(), "nothing is kept");
    }

    #[test]
    fn domains() {
        for (did, expected) in [
            ("did:web:a.b.example.com:x", "example.com"),
            ("did:web:Example.com%3A8443", "example.com"),
            ("did:webvh:QmScid:x.example.com:u", "example.com"),
            ("did:webs:example.com:EKey", "example.com"),
            ("did:web:127.0.0.1%3A80:x", "an IP address"),
            ("did:web:0x7f.1", "an IP address"),
            ("did:web:[2001%3Adb8%3A%3A1]:x", "an IP address"),
            ("did:web:localhost%3A1", "localhost"),
            ("did:ethr:0xab", "ethr"),
        ] {
            assert_eq!(domain(did), expected, "{did}");
        }
    }
}
