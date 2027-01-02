//! Log volume and privacy helpers shared by the data plane.
//!
//! - [`install_log_key`]: the deployment's DID pseudonym key, read from (or
//!   created in) the store at start. Every log line that names a DID prints
//!   [`hash_log`] / [`did_log`] (a keyed pseudonym), never the DID or its
//!   SHA-256. See `affinidi_messaging_mediator_common::log_pseudonym`.
//! - [`live_transition`]: live delivery is logged at INFO only when it turns
//!   on or off for a session; a client re-asserting the state it is already
//!   in is DEBUG.
//! - [`RefusalThrottle`]: queue-limit refusals are logged at most once per
//!   [`REFUSAL_WINDOW`] per (gate, sender, recipient), carrying how many were
//!   refused since that pair's last line. Its memory is capped at
//!   [`REFUSAL_PAIRS_CAP`] pairs.
//! - [`sender_text`] and [`cut`]: text a sender chose (a message id, a type)
//!   is cut to [`SENDER_TEXT_MAX`] characters before it is logged or repeated
//!   in a refusal.
//! - [`error_text`]: an error of a library that may quote such text, or a DID.
//! - [`summary_loop`]: one `event="summary"` INFO line a minute with the
//!   connection, live-delivery and refusal counts, and the most-refused pairs.
//!
//! The counters and the throttle are process-wide: a process running several
//! mediators (tests) shares them, which only merges their summaries.

use affinidi_messaging_mediator_common::{
    log_pseudonym,
    store::MediatorStore,
    tasks::forwarding::peer_text::{PEER_TEXT_LIMIT, escape_controls, sanitize},
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tracing::{info, warn};

pub(crate) use affinidi_messaging_mediator_common::log_pseudonym::{
    of_did as did_log, of_hash as hash_log,
};

/// Most characters of a text its sender chose that a log line or a refusal
/// repeats.
pub(crate) const SENDER_TEXT_MAX: usize = 512;

/// The first [`SENDER_TEXT_MAX`] characters of `text`. For a field logged with
/// `Debug`, which escapes control characters itself.
pub(crate) fn cut(text: &str) -> &str {
    match text.char_indices().nth(SENDER_TEXT_MAX) {
        Some((end, _)) => &text[..end],
        None => text,
    }
}

/// `text` as a log line or a refusal repeats it: [`cut`], with an ellipsis
/// where something is missing, and with control characters escaped.
pub(crate) fn sender_text(text: impl std::fmt::Display) -> String {
    let text = text.to_string();
    let kept = cut(&text);
    let mut out = escape_controls(kept);
    if kept.len() < text.len() {
        out.push('…');
    }
    out
}

/// An error's `text` as a log line shows it: every DID in it, also within a URL,
/// as its pseudonym ([`did_log`]), and the rest through [`sanitize`], so it
/// is one line of a bounded length. For an error that may quote what a sender or
/// a DID's host wrote.
pub(crate) fn error_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(PEER_TEXT_LIMIT));
    let mut rest = text;
    // What is past the limit is cut anyway.
    while out.len() <= PEER_TEXT_LIMIT
        && let Some(at) = rest.find("did:")
    {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let did = leading_did(rest);
        if did.is_empty() {
            out.push_str("did:");
            rest = &rest["did:".len()..];
        } else {
            out.push_str(&did_log(did).to_string());
            rest = &rest[did.len()..];
        }
    }
    out.push_str(rest);
    sanitize(&out)
}

/// The DID that `text` begins with, with a query (`?src=`) if it has one; empty
/// when there is only a prefix, such as `did:key` in a sentence.
///
/// An empty answer has read no further `did:`, so [`error_text`] reads no part
/// of a text again and again.
fn leading_did(text: &str) -> &str {
    let id = |c: char| c.is_ascii_alphanumeric() || "._:%-=".contains(c);
    let query = |c: char| id(c) || "?/&+~@".contains(c);
    let end = |from: usize, part: &dyn Fn(char) -> bool| {
        let tail = &text[from..];
        from + tail.find(|c| !part(c)).unwrap_or(tail.len())
    };
    let method = end("did:".len(), &|c| c.is_ascii_alphanumeric());
    if method == "did:".len() || !text[method..].starts_with(':') {
        return "";
    }
    // From here on only `.`, `:` and `?` lead to an empty answer.
    let mut to = end(method, &id);
    if text[to..].starts_with('?') {
        to = end(to, &query);
    }
    // Punctuation of the sentence around it.
    let did = text[..to].trim_end_matches(['.', ':', '?']);
    if did.len() > method + 1 { did } else { "" }
}

/// At most one queue-refusal WARN per pair in this window.
pub(crate) const REFUSAL_WINDOW: Duration = Duration::from_secs(60);

/// Pairs the refusal throttle remembers. Past it the least recently logged
/// pair is forgotten, so a sender cycling through recipients cannot grow it.
pub(crate) const REFUSAL_PAIRS_CAP: usize = 1024;

/// Pairs named in a summary line.
const SUMMARY_TOP: usize = 3;

/// How often [`summary_loop`] logs.
pub(crate) const SUMMARY_EVERY: Duration = Duration::from_secs(60);

/// Read the deployment's log pseudonym key from the store, creating it on the
/// first start, and install it. Never fails the start: a store that cannot
/// keep it leaves a per-process key in place (pseudonyms then change on
/// restart), with a warning. The key itself is never logged.
pub(crate) async fn install_log_key(store: &dyn MediatorStore) {
    match log_pseudonym::install_from_store(store).await {
        (log_pseudonym::KeySource::ProcessOnly, why) => warn!(
            event = "log.pseudonym_key",
            "could not read or create the log pseudonym key ({}); using a per-process key \
             (pseudonyms change on restart)",
            why.unwrap_or_default()
        ),
        (source, _) => info!(
            event = "log.pseudonym_key",
            created = source == log_pseudonym::KeySource::Created,
            "DIDs in logs are keyed pseudonyms"
        ),
    }
}

/// The live-delivery state a session moved to, or `None` when it asked for
/// the state it was already in (the common case: clients re-assert it).
pub(crate) fn live_transition(was_active: bool, active: bool) -> Option<&'static str> {
    match (was_active, active) {
        (false, true) => Some("on"),
        (true, false) => Some("off"),
        _ => None,
    }
}

// ─── Summary counters ───────────────────────────────────────────────────────

static WS_OPENED: AtomicU64 = AtomicU64::new(0);
static WS_CLOSED: AtomicU64 = AtomicU64::new(0);
static LIVE_ON: AtomicU64 = AtomicU64::new(0);
static LIVE_OFF: AtomicU64 = AtomicU64::new(0);

/// A WebSocket connection was established.
pub(crate) fn note_ws_opened() {
    WS_OPENED.fetch_add(1, Ordering::Relaxed);
}

/// A WebSocket connection closed.
pub(crate) fn note_ws_closed() {
    WS_CLOSED.fetch_add(1, Ordering::Relaxed);
}

/// A session's live delivery changed (`"on"` or `"off"`).
///
/// The summary's `live_on` / `live_off` count live delivery entering and
/// leaving a DID's live slot on this instance, so `live_on - live_off` over a
/// period is the change in how many slots are live. An explicit turn-on or
/// turn-off comes here; a live slot that goes away without one (its socket
/// closed, or another socket or instance took the DID) is
/// [`note_live_slot_left`].
pub(crate) fn note_live_transition(state: &str) {
    if state == "on" {
        LIVE_ON.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        test_counts::bump(|c| c.0 += 1);
    } else {
        note_live_off();
    }
}

/// A DID's live slot was installed already live (a standby entry that
/// had asked for live delivery took the slot): counted in `live_on`.
pub(crate) fn note_live_slot_entered() {
    note_live_transition("on");
}

/// A live slot went away with live delivery still on: its socket closed, or
/// another socket or instance took the DID. Counted in `live_off`, so that a
/// socket closing while live is not left counted as live.
pub(crate) fn note_live_slot_left() {
    note_live_off();
}

fn note_live_off() {
    LIVE_OFF.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    test_counts::bump(|c| c.1 += 1);
}

/// Per-thread copies of `live_on` / `live_off` for unit tests: the globals
/// are shared by every test running in parallel. A `#[tokio::test]` runs on
/// its own thread, so these see only that test's changes.
#[cfg(test)]
pub(crate) mod test_counts {
    use std::cell::Cell;

    thread_local! {
        static COUNTS: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
    }

    pub(super) fn bump(f: impl FnOnce(&mut (u64, u64))) {
        COUNTS.with(|c| {
            let mut v = c.get();
            f(&mut v);
            c.set(v);
        });
    }

    /// `(live_on, live_off)` counted on this thread so far.
    #[cfg(feature = "memory-backend")]
    pub(crate) fn live() -> (u64, u64) {
        COUNTS.with(|c| c.get())
    }
}

// ─── Queue-limit refusals ───────────────────────────────────────────────────

/// One refusing gate and the DID hashes it refused between. A gate that
/// knows only one side leaves the other empty.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RefusalKey {
    pub gate: &'static str,
    pub sender: String,
    pub recipient: String,
}

#[derive(Debug)]
struct PairState {
    /// When this pair last had a WARN line.
    last_logged: Instant,
    /// Refusals since then, not yet in a WARN line.
    suppressed: u64,
    /// Refusals since the last summary.
    in_summary: u64,
}

/// Rate-limits queue-refusal log lines per pair. See the module docs.
#[derive(Debug)]
pub(crate) struct RefusalThrottle {
    pairs: HashMap<RefusalKey, PairState>,
    cap: usize,
    window: Duration,
    /// Refusals since the last summary, every pair.
    total: u64,
}

impl RefusalThrottle {
    pub(crate) fn new(cap: usize, window: Duration) -> Self {
        Self {
            pairs: HashMap::new(),
            cap: cap.max(1),
            window,
            total: 0,
        }
    }

    /// Count one refusal. `Some(n)` when it should be logged now, `n` being
    /// the refusals for this pair since its previous line (this one
    /// included); `None` when it is suppressed.
    pub(crate) fn record(&mut self, key: RefusalKey, now: Instant) -> Option<u64> {
        self.total += 1;
        if let Some(pair) = self.pairs.get_mut(&key) {
            pair.in_summary += 1;
            if now.saturating_duration_since(pair.last_logged) >= self.window {
                let refused = pair.suppressed + 1;
                pair.suppressed = 0;
                pair.last_logged = now;
                return Some(refused);
            }
            pair.suppressed += 1;
            return None;
        }
        if self.pairs.len() >= self.cap {
            self.evict(now);
        }
        self.pairs.insert(
            key,
            PairState {
                last_logged: now,
                suppressed: 0,
                in_summary: 1,
            },
        );
        Some(1)
    }

    /// Make room for one pair: forget the pairs whose window has passed, and
    /// if none has, the one logged longest ago.
    fn evict(&mut self, now: Instant) {
        let window = self.window;
        self.pairs
            .retain(|_, p| now.saturating_duration_since(p.last_logged) < window);
        if self.pairs.len() >= self.cap
            && let Some(oldest) = self
                .pairs
                .iter()
                .min_by_key(|(_, p)| p.last_logged)
                .map(|(k, _)| k.clone())
        {
            self.pairs.remove(&oldest);
        }
    }

    /// The refusals since the last call, and the `top` pairs refused most in
    /// that time; resets both. Pairs whose window has passed are forgotten.
    pub(crate) fn take_summary(
        &mut self,
        top: usize,
        now: Instant,
    ) -> (u64, Vec<(RefusalKey, u64)>) {
        let total = std::mem::take(&mut self.total);
        let mut counts: Vec<(RefusalKey, u64)> = self
            .pairs
            .iter_mut()
            .filter_map(|(k, p)| {
                let n = std::mem::take(&mut p.in_summary);
                (n > 0).then(|| (k.clone(), n))
            })
            .collect();
        counts.sort_by_key(|c| std::cmp::Reverse(c.1));
        counts.truncate(top);
        let window = self.window;
        self.pairs
            .retain(|_, p| now.saturating_duration_since(p.last_logged) < window);
        (total, counts)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.pairs.len()
    }
}

static REFUSALS: LazyLock<Mutex<RefusalThrottle>> =
    LazyLock::new(|| Mutex::new(RefusalThrottle::new(REFUSAL_PAIRS_CAP, REFUSAL_WINDOW)));

/// Count a queue-limit refusal, logging it at WARN unless this pair already
/// had a line in the last [`REFUSAL_WINDOW`]. Log output only: the refusal
/// sent to the client is unchanged, and the refusal metric is counted by the
/// caller.
pub(crate) fn queue_refused(gate: &'static str, sender: &str, recipient: &str) {
    let key = RefusalKey {
        gate,
        sender: sender.to_string(),
        recipient: recipient.to_string(),
    };
    let refused = REFUSALS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(key, Instant::now());
    if let Some(refused) = refused {
        warn!(
            event = "queue.refused",
            gate,
            sender = %side(sender),
            recipient = %side(recipient),
            refused,
            window_secs = REFUSAL_WINDOW.as_secs(),
            "queue limit refused messages"
        );
    }
}

/// The pseudonym of one side of a refusal, or `-` when the gate has none.
fn side(did_hash: &str) -> String {
    if did_hash.is_empty() {
        "-".into()
    } else {
        log_pseudonym::hash_pseudonym(did_hash)
    }
}

/// Log one `event="summary"` line every [`SUMMARY_EVERY`]. Runs until
/// aborted.
pub(crate) async fn summary_loop() {
    let mut tick = tokio::time::interval(SUMMARY_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The first tick is immediate; a summary of nothing is not worth a line.
    tick.tick().await;
    loop {
        tick.tick().await;
        log_summary();
    }
}

fn log_summary() {
    let (refused, top) = REFUSALS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take_summary(SUMMARY_TOP, Instant::now());
    let top_refused = top
        .iter()
        .map(|(k, n)| format!("{}:{}>{}={n}", k.gate, side(&k.sender), side(&k.recipient)))
        .collect::<Vec<_>>()
        .join(",");
    info!(
        event = "summary",
        window_secs = SUMMARY_EVERY.as_secs(),
        ws_opened = WS_OPENED.swap(0, Ordering::Relaxed),
        ws_closed = WS_CLOSED.swap(0, Ordering::Relaxed),
        live_on = LIVE_ON.swap(0, Ordering::Relaxed),
        live_off = LIVE_OFF.swap(0, Ordering::Relaxed),
        queue_refused = refused,
        top_refused = %top_refused,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(gate: &'static str, s: &str, r: &str) -> RefusalKey {
        RefusalKey {
            gate,
            sender: s.into(),
            recipient: r.into(),
        }
    }

    #[test]
    fn an_error_is_one_bounded_line_with_dids_as_pseudonyms() {
        let did = "did:web:signer.example:a%3A1";
        let name = did_log(did).to_string();
        for (text, shown) in [
            ("no DID\nin it", "no DID\\nin it".to_string()),
            ("issuer's did:key: bad", "issuer's did:key: bad".into()),
            ("did:", "did:".into()),
            (
                &format!("made by {did}, not {did}."),
                format!("made by {name}, not {name}."),
            ),
            (
                &format!("{did}#key-1\u{202e}"),
                format!("{name}#key-1\\u{{202e}}"),
            ),
            (
                &format!("<https://h/{did}/x>"),
                format!("<https://h/{name}/x>"),
            ),
            (&format!("{did}\nforged"), format!("{name}\\nforged")),
        ] {
            assert_eq!(error_text(text), shown);
        }
        let scid = "did:scid:vh:1:Qm1?src=https://signer.example/a";
        assert_eq!(
            error_text(&format!("resolve {scid}: no")),
            format!("resolve {}: no", did_log(scid))
        );
        let long = error_text(&"did:x:y ".repeat(100_000));
        assert!(long.len() < 2 * PEER_TEXT_LIMIT, "{}", long.len());
        assert!(!long.contains("did:x:y"), "{long}");
    }

    /// A megabyte is read once, whatever it looks like. Read again at each
    /// `did:`, the first two take many seconds here.
    #[test]
    fn a_long_error_is_read_once() {
        const MB: usize = 1 << 20;
        for (name, text) in [
            ("no method", "did::".repeat(200_000)),
            ("then colons", "did::".repeat(500) + &":".repeat(MB)),
            ("method only", "did:x".to_string() + &"x".repeat(MB)),
            ("methods only", "did:x ".repeat(200_000)),
            ("colons for an id", "did:x:".to_string() + &":".repeat(MB)),
            ("dots for an id", "did:x:".to_string() + &".".repeat(MB)),
            ("queries for an id", "did:x:".to_string() + &"?".repeat(MB)),
            ("no id", "did:x:. ".repeat(150_000)),
            ("trimmed", "did:x:y".to_string() + &".:?".repeat(MB / 3)),
            ("all trimmed", "did:x:y.: ".repeat(100_000)),
        ] {
            let start = Instant::now();
            let shown = error_text(&text);
            let took = start.elapsed();
            assert!(took < Duration::from_secs(2), "{name}: {took:?}");
            assert!(shown.len() < 2 * PEER_TEXT_LIMIT, "{name}: {}", shown.len());
        }
        // What only looks like a start hides no DID after it.
        let did = "did:web:signer.example";
        for start in ["did::", "did:x ", "did:x:. "] {
            let shown = error_text(&format!("{start}{did}"));
            assert_eq!(shown, format!("{start}{}", did_log(did)));
        }
    }

    #[test]
    fn text_a_sender_chose_is_cut_and_escaped() {
        let type_ = "https://didcomm.org/trust-ping/2.0/ping";
        assert_eq!(sender_text(type_), type_);
        assert_eq!(
            sender_text("é".repeat(SENDER_TEXT_MAX)).chars().count(),
            512
        );
        let long = sender_text("é".repeat(1_000_000));
        assert_eq!(long, format!("{}…", "é".repeat(SENDER_TEXT_MAX)));
        assert_eq!(sender_text("a\nWARN forged"), "a\\nWARN forged");
        assert_eq!(cut("short"), "short");
    }

    #[test]
    fn live_delivery_logs_only_changes() {
        assert_eq!(live_transition(false, true), Some("on"));
        assert_eq!(live_transition(true, false), Some("off"));
        assert_eq!(live_transition(true, true), None);
        assert_eq!(live_transition(false, false), None);
    }

    #[test]
    fn a_pair_is_logged_once_per_window_with_the_suppressed_count() {
        let mut t = RefusalThrottle::new(16, Duration::from_secs(60));
        let start = Instant::now();
        let k = key("peer", "a", "b");
        assert_eq!(t.record(k.clone(), start), Some(1));
        for i in 1..=5 {
            assert_eq!(
                t.record(k.clone(), start + Duration::from_secs(i * 10 - 1)),
                None
            );
        }
        // The window has passed: one line, carrying the five suppressed and
        // this one.
        assert_eq!(
            t.record(k.clone(), start + Duration::from_secs(60)),
            Some(6)
        );
        assert_eq!(t.record(k.clone(), start + Duration::from_secs(61)), None);
        // Another pair is not held back by the first.
        assert_eq!(t.record(key("peer", "a", "c"), start), Some(1));
    }

    #[test]
    fn memory_is_capped() {
        let mut t = RefusalThrottle::new(8, Duration::from_secs(60));
        let now = Instant::now();
        for i in 0..1000u64 {
            let at = now + Duration::from_millis(i);
            assert_eq!(t.record(key("peer", "a", &i.to_string()), at), Some(1));
            assert!(t.len() <= 8);
        }
        // The pairs logged longest ago went first; the newest is still held.
        assert_eq!(
            t.record(key("peer", "a", "999"), now + Duration::from_millis(1000)),
            None
        );
    }

    #[test]
    fn the_summary_counts_and_resets() {
        let mut t = RefusalThrottle::new(16, Duration::from_secs(60));
        let now = Instant::now();
        for _ in 0..3 {
            t.record(key("peer", "a", "b"), now);
        }
        t.record(key("sender", "c", ""), now);
        let (total, top) = t.take_summary(1, now);
        assert_eq!(total, 4);
        assert_eq!(top, vec![(key("peer", "a", "b"), 3)]);
        let (total, top) = t.take_summary(3, now);
        assert_eq!((total, top.len()), (0, 0));
        // Pairs whose window has passed are forgotten at the summary.
        t.take_summary(3, now + Duration::from_secs(61));
        assert_eq!(t.len(), 0);
    }
}
