//! Running totals for the traffic monitor: how many messages, how fast, and
//! which accounts are busiest, since the monitor started.
//!
//! A message is counted once, when it arrives (`received`), so the rates are
//! messages per second rather than monitor events per second (one message
//! produces several: received, stored, delivered, deleted). Deliveries and
//! refusals are counted against the account they concern.
//!
//! The totals cover what the monitor saw: events the mediator dropped for the
//! rate limit, or lost in transit, are not in them (the pane's title shows how
//! many).
//!
//! Memory is bounded whatever the traffic: at most [`MAX_ACCOUNTS`] accounts are
//! tracked (a recipient comes from an envelope's cleartext header, so a sender
//! can name any number of them), the least recently seen giving way; the
//! ten-second rate is kept in one-second buckets; and counters saturate rather
//! than wrap.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use affinidi_messaging_mediator_admin::MonitorEvent;
use affinidi_messaging_mediator_admin::specs::monitor::event::v0_4::{
    EnvelopeProtection, PqKem, TrafficStage, WireProtocol,
};

/// The window the "now" rate is measured over.
const RECENT: Duration = Duration::from_secs(10);
/// Most accounts tracked at once; beyond it the least recently seen is dropped.
pub const MAX_ACCOUNTS: usize = 5_000;

/// One account's traffic since the monitor started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountTally {
    /// Messages it sent that arrived at the mediator.
    pub sent: u64,
    /// Messages addressed to it that arrived.
    pub addressed: u64,
    /// Messages handed to it (collected, pushed or relayed to it).
    pub delivered: u64,
    /// Its messages the mediator refused.
    pub refused: u64,
    /// Bytes of the messages it sent.
    pub bytes: u64,
    /// When it last appeared.
    pub last: Option<Instant>,
}

impl AccountTally {
    /// How busy it has been: everything it was part of.
    pub fn activity(&self) -> u64 {
        self.sent + self.addressed + self.delivered + self.refused
    }
}

/// Messages that arrived, split by the wire they arrived on. The mediator
/// reports one of `didcomm`, `didcommV1`, `tsp` or anything else; the last is
/// counted as `other`, which is what the monitor calls a message it could not
/// classify.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolMix {
    /// Arrivals over DIDComm v2.
    pub didcomm: u64,
    /// Arrivals over DIDComm v1 (Aries RFC 0019).
    pub didcomm_v1: u64,
    /// Arrivals over TSP.
    pub tsp: u64,
    /// Arrivals the monitor could not classify, or on a wire this console
    /// does not know.
    pub other: u64,
}

impl ProtocolMix {
    /// Everything counted here.
    pub fn total(&self) -> u64 {
        self.didcomm
            .saturating_add(self.didcomm_v1)
            .saturating_add(self.tsp)
            .saturating_add(self.other)
    }

    /// TSP's share of it, as a percentage. `None` when nothing is counted yet
    /// — a share of no messages is not zero, it is unknown.
    pub fn tsp_share(&self) -> Option<f64> {
        let total = self.total();
        (total > 0).then(|| self.tsp as f64 * 100.0 / total as f64)
    }

    pub(crate) fn record(&mut self, protocol: WireProtocol) {
        let slot = match protocol {
            WireProtocol::Didcomm => &mut self.didcomm,
            WireProtocol::DidcommV1 => &mut self.didcomm_v1,
            WireProtocol::Tsp => &mut self.tsp,
            _ => &mut self.other,
        };
        *slot = slot.saturating_add(1);
    }
}

/// Messages that arrived, split by how they were protected on arrival, as
/// the mediator classified them (`monitor/event` 0.4). `unknown` is a message
/// it did not classify, or a mediator that does not report the class.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeMix {
    /// Hybrid post-quantum on every layer.
    pub pq_hybrid: u64,
    /// Of those, the weakest layer ML-KEM-768.
    pub mlkem768: u64,
    /// Of those, ML-KEM-1024 throughout.
    pub mlkem1024: u64,
    /// Encrypted, with no post-quantum KEM on at least one layer.
    pub classical: u64,
    /// Signed-only or plaintext.
    pub unencrypted: u64,
    /// Not classified.
    pub unknown: u64,
}

impl EnvelopeMix {
    /// Messages with a class.
    pub fn classified(&self) -> u64 {
        self.pq_hybrid
            .saturating_add(self.classical)
            .saturating_add(self.unencrypted)
    }

    /// The hybrid post-quantum share of the classified messages, as a
    /// percentage. Unclassified ones are left out, never counted as
    /// classical: `None` until something has a class.
    pub fn pq_share(&self) -> Option<f64> {
        let classified = self.classified();
        (classified > 0).then(|| self.pq_hybrid as f64 * 100.0 / classified as f64)
    }

    pub(crate) fn record(&mut self, envelope: Option<EnvelopeProtection>, kem: Option<PqKem>) {
        let slot = match envelope {
            Some(EnvelopeProtection::PqHybrid) => {
                match kem {
                    Some(PqKem::Mlkem768) => self.mlkem768 = self.mlkem768.saturating_add(1),
                    Some(PqKem::Mlkem1024) => self.mlkem1024 = self.mlkem1024.saturating_add(1),
                    _ => {}
                }
                &mut self.pq_hybrid
            }
            Some(EnvelopeProtection::Classical) => &mut self.classical,
            Some(EnvelopeProtection::Unencrypted) => &mut self.unencrypted,
            _ => &mut self.unknown,
        };
        *slot = slot.saturating_add(1);
    }
}

/// Totals since the monitor started.
#[derive(Clone, Debug)]
pub struct TrafficTally {
    started: Instant,
    /// Messages that arrived.
    pub messages: u64,
    /// Those messages, split by wire protocol.
    pub protocols: ProtocolMix,
    /// Those messages, split by how they were protected on arrival.
    pub envelopes: EnvelopeMix,
    /// Bytes of the messages that arrived.
    pub bytes: u64,
    /// Messages refused.
    pub refused: u64,
    /// Arrivals within the last [`RECENT`], in one-second buckets
    /// (bucket start, count), for the "now" rate.
    recent: VecDeque<(Instant, u64)>,
    accounts: HashMap<String, AccountTally>,
}

impl TrafficTally {
    /// Empty totals, counted from `now`.
    pub fn new(now: Instant) -> Self {
        Self {
            started: now,
            messages: 0,
            protocols: ProtocolMix::default(),
            envelopes: EnvelopeMix::default(),
            bytes: 0,
            refused: 0,
            recent: VecDeque::new(),
            accounts: HashMap::new(),
        }
    }

    /// When counting started.
    pub fn started(&self) -> Instant {
        self.started
    }

    /// Count one monitor event.
    pub fn record(&mut self, e: &MonitorEvent, now: Instant) {
        let from = e.from.as_deref().map(String::as_str);
        let to = e.to.as_deref().map(String::as_str);
        let size = e.size.unwrap_or(0);
        match e.stage {
            TrafficStage::Received => {
                self.messages = self.messages.saturating_add(1);
                self.protocols.record(e.protocol);
                self.envelopes.record(e.envelope, e.pq_kem);
                self.bytes = self.bytes.saturating_add(size);
                match self.recent.back_mut() {
                    Some((start, n)) if now.duration_since(*start) < Duration::from_secs(1) => {
                        *n = n.saturating_add(1);
                    }
                    _ => self.recent.push_back((now, 1)),
                }
                if let Some(from) = from {
                    let a = self.account(from, now);
                    a.sent = a.sent.saturating_add(1);
                    a.bytes = a.bytes.saturating_add(size);
                }
                if let Some(to) = to {
                    let a = self.account(to, now);
                    a.addressed = a.addressed.saturating_add(1);
                }
            }
            TrafficStage::Delivered => {
                if let Some(to) = to {
                    let a = self.account(to, now);
                    a.delivered = a.delivered.saturating_add(1);
                }
            }
            TrafficStage::Refused => {
                self.refused = self.refused.saturating_add(1);
                if let Some(from) = from {
                    let a = self.account(from, now);
                    a.refused = a.refused.saturating_add(1);
                }
            }
            _ => {}
        }
        self.forget_before(now);
    }

    fn account(&mut self, hash: &str, now: Instant) -> &mut AccountTally {
        if !self.accounts.contains_key(hash) && self.accounts.len() >= MAX_ACCOUNTS {
            // Make room: drop the account seen least recently.
            if let Some(oldest) = self
                .accounts
                .iter()
                .min_by_key(|(_, a)| a.last)
                .map(|(k, _)| k.clone())
            {
                self.accounts.remove(&oldest);
            }
        }
        let a = self.accounts.entry(hash.to_string()).or_default();
        a.last = Some(now);
        a
    }

    fn forget_before(&mut self, now: Instant) {
        while self
            .recent
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > RECENT)
        {
            self.recent.pop_front();
        }
    }

    /// Messages per second since counting started.
    pub fn rate(&self, now: Instant) -> f64 {
        let secs = now.duration_since(self.started).as_secs_f64();
        if secs < 1.0 {
            self.messages as f64
        } else {
            self.messages as f64 / secs
        }
    }

    /// Messages per second over the last ten seconds.
    pub fn rate_now(&self, now: Instant) -> f64 {
        let in_window: u64 = self
            .recent
            .iter()
            .filter(|(t, _)| now.duration_since(*t) <= RECENT)
            .map(|(_, n)| n)
            .sum();
        in_window as f64 / RECENT.as_secs_f64()
    }

    /// The `n` busiest accounts, busiest first.
    pub fn top(&self, n: usize) -> Vec<(&str, &AccountTally)> {
        let mut all: Vec<(&str, &AccountTally)> =
            self.accounts.iter().map(|(k, v)| (k.as_str(), v)).collect();
        all.sort_by(|a, b| {
            b.1.activity()
                .cmp(&a.1.activity())
                .then_with(|| a.0.cmp(b.0))
        });
        all.truncate(n);
        all
    }

    /// How many accounts have appeared.
    pub fn accounts(&self) -> usize {
        self.accounts.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event_full(stage: &str, from: &str, to: &str, size: u64, protocol: &str) -> MonitorEvent {
        serde_json::from_value(json!({
            "stage": stage, "from": from, "to": to, "size": size, "protocol": protocol,
            "channel": "rest", "direction": "inbound", "occurredAt": "2026-09-21T10:00:00Z",
        }))
        .expect("a monitor event")
    }

    fn event(stage: &str, from: &str, to: &str, size: u64) -> MonitorEvent {
        event_full(stage, from, to, size, "didcomm")
    }

    fn event_on(stage: &str, protocol: &str) -> MonitorEvent {
        event_full(stage, "a", "b", 1, protocol)
    }

    fn arrival_protected(envelope: Option<&str>, kem: Option<&str>) -> MonitorEvent {
        let mut v = serde_json::to_value(event("received", "a", "b", 1)).unwrap();
        if let Some(c) = envelope {
            v["envelope"] = json!(c);
        }
        if let Some(k) = kem {
            v["pqKem"] = json!(k);
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn the_pq_share_is_of_classified_arrivals_only() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        assert_eq!(t.envelopes.pq_share(), None, "no traffic, no share");
        t.record(&arrival_protected(None, None), t0);
        assert_eq!(t.envelopes.pq_share(), None, "unknown is not classical");

        t.record(&arrival_protected(Some("pqHybrid"), Some("mlkem1024")), t0);
        t.record(&arrival_protected(Some("pqHybrid"), Some("mlkem768")), t0);
        t.record(&arrival_protected(Some("classical"), None), t0);
        t.record(&arrival_protected(Some("unencrypted"), None), t0);
        let m = t.envelopes;
        assert_eq!((m.pq_hybrid, m.mlkem1024, m.mlkem768), (2, 1, 1));
        assert_eq!((m.classical, m.unencrypted, m.unknown), (1, 1, 1));
        assert!((m.pq_share().unwrap() - 50.0).abs() < 1e-9);

        // Only arrivals count: a later step of the same message does not.
        let mut stored = serde_json::to_value(arrival_protected(Some("classical"), None)).unwrap();
        stored["stage"] = json!("stored");
        t.record(&serde_json::from_value(stored).unwrap(), t0);
        assert_eq!(t.envelopes.classical, 1);
    }

    #[test]
    fn arrivals_are_split_by_wire_protocol() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        assert_eq!(t.protocols.tsp_share(), None, "no traffic, no share");

        for protocol in ["tsp", "tsp", "didcomm", "didcommV1", "other"] {
            t.record(&event_on("received", protocol), t0);
        }
        // A stage that is not an arrival is not counted twice.
        t.record(&event_on("delivered", "tsp"), t0);

        assert_eq!(t.protocols.tsp, 2);
        assert_eq!(t.protocols.didcomm, 1);
        assert_eq!(t.protocols.didcomm_v1, 1);
        assert_eq!(t.protocols.other, 1, "an unknown wire counts as other");
        assert_eq!(t.protocols.total(), t.messages);
        assert!((t.protocols.tsp_share().unwrap() - 40.0).abs() < 1e-9);
    }

    #[test]
    fn a_message_is_counted_once_however_many_steps_it_takes() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        for stage in ["received", "stored", "delivered", "deleted"] {
            t.record(&event(stage, "alice", "bob", 100), t0);
        }
        assert_eq!(t.messages, 1);
        assert_eq!(t.bytes, 100);
        let top = t.top(10);
        let bob = top.iter().find(|(h, _)| *h == "bob").unwrap().1;
        assert_eq!((bob.addressed, bob.delivered), (1, 1));
        let alice = top.iter().find(|(h, _)| *h == "alice").unwrap().1;
        assert_eq!((alice.sent, alice.bytes), (1, 100));
    }

    #[test]
    fn refusals_count_against_the_sender() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        t.record(&event("refused", "mallory", "bob", 10), t0);
        assert_eq!(t.refused, 1);
        assert_eq!(t.messages, 0);
        assert_eq!(t.top(1)[0].0, "mallory");
        assert_eq!(t.top(1)[0].1.refused, 1);
    }

    #[test]
    fn rates_cover_the_whole_run_and_the_last_ten_seconds() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        // 20 messages at the start, then 5 in the last 10 s of a 40 s run.
        for _ in 0..20 {
            t.record(&event("received", "a", "b", 1), t0);
        }
        let later = t0 + Duration::from_secs(35);
        for _ in 0..5 {
            t.record(&event("received", "a", "b", 1), later);
        }
        let now = t0 + Duration::from_secs(40);
        assert!((t.rate(now) - 25.0 / 40.0).abs() < 1e-9);
        assert!((t.rate_now(now) - 0.5).abs() < 1e-9, "{}", t.rate_now(now));
    }

    #[test]
    fn tracked_accounts_are_capped_and_the_stalest_gives_way() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        for i in 0..MAX_ACCOUNTS + 10 {
            let now = t0 + Duration::from_millis(i as u64);
            t.record(&event("delivered", "x", &format!("acct-{i}"), 1), now);
        }
        assert_eq!(t.accounts(), MAX_ACCOUNTS);
        let kept: Vec<&str> = t.top(MAX_ACCOUNTS).into_iter().map(|(h, _)| h).collect();
        assert!(!kept.contains(&"acct-0"), "the oldest was dropped");
        assert!(kept.contains(&format!("acct-{}", MAX_ACCOUNTS + 9).as_str()));
    }

    #[test]
    fn counters_saturate_and_the_rate_window_stays_small() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        t.record(&event("received", "a", "b", u64::MAX), t0);
        t.record(&event("received", "a", "b", u64::MAX), t0);
        assert_eq!(t.bytes, u64::MAX);
        for _ in 0..10_000 {
            t.record(&event("received", "a", "b", 1), t0);
        }
        assert!(
            t.recent.len() <= 2,
            "one bucket per second, not one entry per message"
        );
        assert!((t.rate_now(t0) - 10_002.0 / 10.0).abs() < 1e-9);
    }

    #[test]
    fn the_busiest_accounts_come_first() {
        let t0 = Instant::now();
        let mut t = TrafficTally::new(t0);
        for _ in 0..3 {
            t.record(&event("received", "busy", "x", 1), t0);
        }
        t.record(&event("received", "quiet", "y", 1), t0);
        let top: Vec<&str> = t.top(2).into_iter().map(|(h, _)| h).collect();
        assert_eq!(top[0], "busy");
        assert_eq!(t.accounts(), 4);
    }
}
