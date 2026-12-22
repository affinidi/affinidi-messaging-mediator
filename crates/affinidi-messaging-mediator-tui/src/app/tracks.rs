//! The monitor's traffic by message rather than by step.
//!
//! The mediator reports steps: a message is received, stored, delivered,
//! deleted. Here the steps that share a `msgId` make one [`Track`], which
//! fills in as they arrive. Traffic with the mediator itself (clients asking
//! for their mail, keeping a connection alive, and what it answers) goes
//! nowhere else, so it is told apart as *control* traffic and counted on its
//! own: there is usually far more of it than of messages.
//!
//! Memory is bounded: at most [`MAX_TRACKS`] tracks, [`MAX_STEPS`] steps each.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use affinidi_messaging_mediator_admin::MonitorEvent;
use affinidi_messaging_mediator_admin::specs::monitor::event::v0_4::{
    EnvelopeProtection, PqKem, TrafficChannel, TrafficStage, WireProtocol,
};
use affinidi_time::Rfc3339Timestamp;

use crate::tally::{EnvelopeMix, ProtocolMix};

/// Tracks kept; beyond it the oldest goes, control traffic first.
const MAX_TRACKS: usize = 2_000;
/// Control tracks kept while there are messages to keep.
const MAX_CONTROL: usize = 500;
/// Steps kept of one message (a message can be handed over many times).
const MAX_STEPS: usize = 32;
/// How long a message may wait in its queue before it is drawn as late.
pub(crate) const LATE: Duration = Duration::from_secs(60);
/// How long a step's pulse runs in the flow view.
pub(crate) const PULSE: Duration = Duration::from_millis(900);
/// How much traffic the rate strips cover, and in how many cells.
pub(crate) const STRIP: Duration = Duration::from_secs(60);
pub(crate) const STRIP_CELLS: usize = 20;

/// One step of a message.
#[derive(Clone, Debug)]
pub(crate) struct Step {
    pub stage: TrafficStage,
    pub at: Rfc3339Timestamp,
    /// When this console heard of it: ages are measured on one clock.
    pub seen: Instant,
    pub channel: TrafficChannel,
    pub size: Option<u64>,
    /// The code of a refusal or failure, and its detail.
    pub outcome: Option<(String, Option<String>)>,
}

/// Where a message has got to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    /// Received, and nothing more yet.
    Arrived,
    /// In its recipient's queue, or queued for another mediator.
    Waiting,
    /// Handed to its recipient, which has not deleted it yet.
    Delivered,
    /// Accepted by the next mediator: this one's part is done.
    Relayed,
    /// Handed over, and deleted from the queue.
    Done,
    /// Deleted with no delivery seen.
    Removed,
    Refused,
    Expired,
    /// A queue emptied by its owner or an administrator.
    Purged,
}

impl Progress {
    /// Whether nothing more is expected.
    pub fn is_final(self) -> bool {
        !matches!(self, Self::Arrived | Self::Waiting | Self::Delivered)
    }

    pub fn is_failure(self) -> bool {
        matches!(self, Self::Refused | Self::Expired)
    }
}

/// One message, as far as the monitor has seen it.
#[derive(Clone, Debug)]
pub(crate) struct Track {
    pub id: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub protocol: WireProtocol,
    pub envelope: Option<EnvelopeProtection>,
    pub pq_kem: Option<PqKem>,
    /// What the message is, where the mediator read it.
    pub message_type: Option<String>,
    pub steps: Vec<Step>,
    /// Counted among the messages: once, when it is known to be one.
    counted: bool,
}

impl Track {
    fn new(e: &MonitorEvent) -> Self {
        Self {
            id: text(&e.msg_id),
            from: None,
            to: None,
            protocol: e.protocol,
            envelope: None,
            pq_kem: None,
            message_type: None,
            steps: Vec::new(),
            counted: false,
        }
    }

    pub fn step(&self, stage: TrafficStage) -> Option<&Step> {
        self.steps.iter().find(|s| s.stage == stage)
    }

    pub fn has(&self, stage: TrafficStage) -> bool {
        self.step(stage).is_some()
    }

    /// The step a refusal or failure was reported on.
    pub fn failure(&self) -> Option<&Step> {
        self.steps.iter().rev().find(|s| s.outcome.is_some())
    }

    pub fn progress(&self) -> Progress {
        use TrafficStage as S;
        let handed_over = self.has(S::Delivered);
        // A relay that failed may be tried again: the last word stands.
        if self.has(S::Refused) || self.steps.last().is_some_and(|s| s.outcome.is_some()) {
            Progress::Refused
        } else if self.has(S::Purged) {
            Progress::Purged
        } else if self.has(S::Deleted) {
            if handed_over {
                Progress::Done
            } else {
                Progress::Removed
            }
        } else if self.has(S::Forwarded) {
            Progress::Relayed
        } else if handed_over {
            Progress::Delivered
        } else if self.has(S::Expired) {
            Progress::Expired
        } else if self.has(S::Stored) {
            Progress::Waiting
        } else {
            Progress::Arrived
        }
    }

    /// When it was first seen.
    pub fn first(&self) -> Option<&Step> {
        self.steps.first()
    }

    /// How long from its first step to `stage`.
    pub fn until(&self, stage: TrafficStage) -> Option<Duration> {
        let first = self.first()?.at.system_time();
        let at = self.step(stage)?.at.system_time();
        // Steps are timed by one mediator, but by a clock that can be set.
        Some(at.duration_since(first).unwrap_or_default())
    }

    /// How long it has waited to be handed over, while it waits.
    pub fn waiting(&self, now: Instant) -> Option<Duration> {
        (self.progress() == Progress::Waiting)
            .then(|| self.step(TrafficStage::Stored))
            .flatten()
            .map(|s| now.duration_since(s.seen))
    }

    pub fn size(&self) -> Option<u64> {
        self.steps.iter().find_map(|s| s.size)
    }

    /// Whether it is traffic with the mediator itself, rather than a message
    /// from one account to another. A refusal is never set aside as control.
    fn is_control(&self, mediator: &str) -> bool {
        if self.progress().is_failure() {
            return false;
        }
        if self.from.as_deref() == Some(mediator) {
            return true;
        }
        // A forward is addressed to the mediator, but carries a message.
        self.to.as_deref() == Some(mediator)
            && !self.message_type.as_deref().is_some_and(is_forward)
    }

    /// Whether it went between `a` and `b`, either way.
    pub fn between(&self, a: Option<&str>, b: Option<&str>) -> bool {
        let (from, to) = (self.from.as_deref(), self.to.as_deref());
        (from, to) == (a, b) || (from, to) == (b, a)
    }
}

/// A routing forward, of DIDComm v2 or v1.
fn is_forward(message_type: &str) -> bool {
    message_type.contains("/routing/") && message_type.ends_with("/forward")
}

/// One of the mediator's string types as plain text.
fn text<T: std::ops::Deref<Target = String>>(v: &Option<T>) -> Option<String> {
    v.as_ref().map(|v| v.to_string())
}

/// Arrivals over the last [`STRIP`], in [`STRIP_CELLS`] buckets.
#[derive(Clone, Debug, Default)]
pub(crate) struct Strip {
    at: VecDeque<(Instant, u64)>,
}

impl Strip {
    fn add(&mut self, now: Instant) {
        match self.at.back_mut() {
            Some((start, n)) if now.duration_since(*start) < Duration::from_secs(1) => *n += 1,
            _ => self.at.push_back((now, 1)),
        }
        while self
            .at
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > STRIP)
        {
            self.at.pop_front();
        }
    }

    /// Counts by age, oldest first.
    pub fn cells(&self, now: Instant) -> [u64; STRIP_CELLS] {
        let mut cells = [0; STRIP_CELLS];
        let width = STRIP.as_millis() / STRIP_CELLS as u128;
        for (at, n) in &self.at {
            let age = (now.duration_since(*at).as_millis() / width) as usize;
            if age < STRIP_CELLS {
                cells[STRIP_CELLS - 1 - age] += n;
            }
        }
        cells
    }

    /// Arrivals in the last minute.
    pub fn total(&self, now: Instant) -> u64 {
        self.cells(now).iter().sum()
    }
}

/// Every message the monitor holds, oldest first.
#[derive(Clone, Debug, Default)]
pub(crate) struct Tracks {
    /// The mediator's own account.
    mediator: String,
    /// By the order they were first seen.
    all: BTreeMap<u64, Track>,
    /// The latest track with each message id.
    by_id: HashMap<String, u64>,
    next: u64,
    /// Messages between accounts since the monitor started, and their mix.
    pub messages: u64,
    pub protocols: ProtocolMix,
    pub envelopes: EnvelopeMix,
    pub message_strip: Strip,
    pub control_strip: Strip,
    /// The last step to arrive, for the flow view's pulse.
    last_step: Option<Instant>,
}

/// What the control traffic held is made of.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ControlMix {
    pub accounts: usize,
    /// Kinds of request, most frequent first.
    pub kinds: Vec<(String, usize)>,
}

/// The traffic one way between two accounts.
#[derive(Clone, Debug)]
pub(crate) struct Flow<'a> {
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub messages: usize,
    pub waiting: usize,
    pub failed: usize,
    /// The most recent message.
    pub last: &'a Track,
}

impl Tracks {
    pub fn new(mediator: String) -> Self {
        Self {
            mediator,
            ..Self::default()
        }
    }

    /// Start the counts again; the tracks held stay on screen.
    pub fn restart(&mut self) {
        self.messages = 0;
        self.protocols = ProtocolMix::default();
        self.envelopes = EnvelopeMix::default();
        self.message_strip = Strip::default();
        self.control_strip = Strip::default();
        for t in self.all.values_mut() {
            t.counted = true;
        }
    }

    /// Add one step to its message, starting a track for a message not seen
    /// before.
    pub fn record(&mut self, e: &MonitorEvent, now: Instant) {
        let serial = self.track_of(e);
        let is_new = !self.all.contains_key(&serial);
        let track = self.all.entry(serial).or_insert_with(|| Track::new(e));
        // `received` names whom the envelope is for, which for a forward is
        // the mediator; the later steps name the recipient.
        let (from, to) = (text(&e.from), text(&e.to));
        if e.stage != TrafficStage::Received || track.to.is_none() {
            track.to = to.or(track.to.take());
        }
        track.from = track.from.take().or(from);
        track.envelope = track.envelope.or(e.envelope);
        track.pq_kem = track.pq_kem.or(e.pq_kem);
        track.message_type = track
            .message_type
            .take()
            .or_else(|| text(&e.message_type).map(|t| clean(&t)));
        if track.protocol == WireProtocol::Other {
            track.protocol = e.protocol;
        }
        if track.steps.len() < MAX_STEPS {
            track.steps.push(Step {
                stage: e.stage,
                at: e.occurred_at.clone(),
                seen: now,
                channel: e.channel,
                size: e.size,
                outcome: e.outcome.as_ref().map(|o| {
                    (
                        clean(o.code.as_str()),
                        o.detail.as_ref().map(|d| clean(d.as_str())),
                    )
                }),
            });
        }

        let control = track.is_control(&self.mediator);
        if !control {
            self.last_step = Some(now);
        }
        if control && is_new {
            self.control_strip.add(now);
        }
        if !control && !track.counted && e.stage != TrafficStage::Purged {
            track.counted = true;
            self.messages = self.messages.saturating_add(1);
            self.protocols.record(track.protocol);
            self.envelopes.record(track.envelope, track.pq_kem);
            self.message_strip.add(now);
        }
        self.make_room();
    }

    /// The track `e` is a step of: the one with its message id, or a new one.
    fn track_of(&mut self, e: &MonitorEvent) -> u64 {
        let serial = self.next;
        let Some(id) = text(&e.msg_id) else {
            self.next += 1;
            return serial;
        };
        if let Some(known) = self.by_id.get(&id).copied()
            // The same bytes sent again are another message.
            && !(e.stage == TrafficStage::Received
                && self.all.get(&known).is_some_and(|t| t.has(e.stage)))
        {
            return known;
        }
        if let Some(earlier) = self.received_as_other_id(e) {
            self.by_id.insert(id, earlier);
            return earlier;
        }
        self.next += 1;
        self.by_id.insert(id, serial);
        serial
    }

    /// The arrival of the TSP message `e` stores, on a mediator that reports
    /// the two under different ids (before 0.71 it named an arrival by the
    /// frame's digest, and the stored message by its text's). The same two
    /// accounts and exactly the size its base64 text has say it is the one.
    fn received_as_other_id(&self, e: &MonitorEvent) -> Option<u64> {
        if e.stage != TrafficStage::Stored || e.protocol != WireProtocol::Tsp {
            return None;
        }
        let (from, to, size) = (text(&e.from), text(&e.to), e.size?);
        self.all
            .iter()
            .rev()
            .take(200)
            .find(|(_, t)| {
                t.steps.len() == 1
                    && t.has(TrafficStage::Received)
                    && t.protocol == WireProtocol::Tsp
                    && t.from == from
                    && t.to == to
                    && t.size().map(|n| (n.saturating_mul(4)).div_ceil(3)) == Some(size)
            })
            .map(|(serial, _)| *serial)
    }

    fn make_room(&mut self) {
        while self.all.len() > MAX_TRACKS {
            let control = |t: &Track| t.is_control(&self.mediator);
            let oldest = self.all.keys().next().copied();
            let spare = (self.all.values().filter(|t| control(t)).count() > MAX_CONTROL)
                .then(|| self.all.iter().find(|(_, t)| control(t)).map(|(k, _)| *k))
                .flatten();
            let Some(serial) = spare.or(oldest) else {
                return;
            };
            self.all.remove(&serial);
            self.by_id.retain(|_, s| *s != serial);
        }
    }

    pub fn get(&self, serial: u64) -> Option<&Track> {
        self.all.get(&serial)
    }

    /// The messages, oldest first; with `control`, the control traffic too.
    pub fn list(&self, control: bool) -> impl DoubleEndedIterator<Item = (u64, &Track)> {
        self.all
            .iter()
            .filter(move |(_, t)| control || !t.is_control(&self.mediator))
            .map(|(serial, t)| (*serial, t))
    }

    pub fn is_control(&self, t: &Track) -> bool {
        t.is_control(&self.mediator)
    }

    /// Messages still waiting to be handed over, and those refused or expired.
    pub fn waiting_and_failed(&self) -> (usize, usize) {
        self.list(false).fold((0, 0), |(w, f), (_, t)| {
            let p = t.progress();
            (
                w + usize::from(p == Progress::Waiting),
                f + usize::from(p.is_failure()),
            )
        })
    }

    /// Who the control traffic of the last minute is with, and what it is.
    pub fn control_mix(&self, now: Instant) -> ControlMix {
        let mut accounts = HashSet::new();
        let mut kinds: HashMap<String, usize> = HashMap::new();
        for t in self.all.values().rev() {
            if t.first().is_none_or(|s| now.duration_since(s.seen) > STRIP) {
                break;
            }
            if !t.is_control(&self.mediator) {
                continue;
            }
            let from_mediator = t.from.as_deref() == Some(self.mediator.as_str());
            accounts.extend(if from_mediator { &t.to } else { &t.from });
            if let Some(kind) = t.message_type.as_deref() {
                *kinds.entry(kind_of(kind)).or_default() += 1;
            }
        }
        let mut kinds: Vec<_> = kinds.into_iter().collect();
        kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ControlMix {
            accounts: accounts.len(),
            kinds,
        }
    }

    /// Messages by who sent them to whom, the busiest first.
    pub fn flows(&self) -> Vec<Flow<'_>> {
        let mut flows: HashMap<(Option<&str>, Option<&str>), Flow<'_>> = HashMap::new();
        for (_, t) in self.list(false) {
            let key = (t.from.as_deref(), t.to.as_deref());
            let flow = flows.entry(key).or_insert(Flow {
                from: key.0,
                to: key.1,
                messages: 0,
                waiting: 0,
                failed: 0,
                last: t,
            });
            let p = t.progress();
            flow.messages += 1;
            flow.waiting += usize::from(p == Progress::Waiting);
            flow.failed += usize::from(p.is_failure());
            flow.last = t;
        }
        let mut flows: Vec<_> = flows.into_values().collect();
        flows.sort_by(|a, b| {
            b.messages
                .cmp(&a.messages)
                .then_with(|| (a.from, a.to).cmp(&(b.from, b.to)))
        });
        flows
    }

    /// Whether a step is recent enough for the flow view to be moving.
    pub fn pulsing(&self, now: Instant) -> bool {
        self.last_step
            .is_some_and(|t| now.duration_since(t) < PULSE)
    }
}

/// The name a message type goes by: what follows its protocol.
/// `https://didcomm.org/messagepickup/3.0/status-request` is
/// `status-request`, and `…/spec/messaging/stats/show/0.2` is `stats/show`.
pub(crate) fn kind_of(message_type: &str) -> String {
    let path = message_type.split(['#', '?']).next().unwrap_or_default();
    let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let is_version = |p: &str| p.starts_with(|c: char| c.is_ascii_digit());
    match parts.as_slice() {
        [.., a, b, last] if is_version(last) => format!("{a}/{b}"),
        [.., last] => (*last).to_string(),
        [] => message_type.to_string(),
    }
}

/// `s` without the characters that could move the cursor or reorder the line:
/// a sender chose some of this text.
fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A step of message `id` from `from` to `to`.
    pub fn step(
        stage: &str,
        id: &str,
        from: &str,
        to: &str,
        extra: serde_json::Value,
    ) -> MonitorEvent {
        let mut v = serde_json::json!({
            "occurredAt": "2026-12-22T05:30:00Z", "direction": "internal", "stage": stage,
            "channel": "websocket", "protocol": "didcomm", "msgId": id, "from": from, "to": to,
            "size": 100,
        });
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(v).expect("a monitor event")
    }
}

#[cfg(test)]
mod tests {
    use super::testing::step;
    use super::*;
    use serde_json::json;

    const FORWARD: &str = "https://didcomm.org/routing/2.0/forward";

    fn tracks(events: &[MonitorEvent]) -> Tracks {
        let mut t = Tracks::new("mediator".into());
        for e in events {
            t.record(e, Instant::now());
        }
        t
    }

    fn only(t: &Tracks) -> &Track {
        let all: Vec<_> = t.list(true).collect();
        assert_eq!(all.len(), 1, "one message");
        all[0].1
    }

    #[test]
    fn a_forwarded_message_is_one_track_from_sender_to_recipient() {
        let mut t = tracks(&[step(
            "received",
            "m1",
            "alice",
            "mediator",
            json!({ "messageType": FORWARD, "envelope": "classical" }),
        )]);
        assert_eq!(only(&t).progress(), Progress::Arrived);
        for (stage, progress, at) in [
            ("stored", Progress::Waiting, "2026-12-22T05:30:00.004Z"),
            ("delivered", Progress::Delivered, "2026-12-22T05:30:00.012Z"),
            ("deleted", Progress::Done, "2026-12-22T05:30:00.020Z"),
        ] {
            let e = step(stage, "m1", "alice", "bob", json!({ "occurredAt": at }));
            t.record(&e, Instant::now());
            assert_eq!(only(&t).progress(), progress);
        }
        let track = only(&t);
        assert_eq!(track.from.as_deref(), Some("alice"));
        assert_eq!(track.to.as_deref(), Some("bob"));
        assert_eq!(
            track.until(TrafficStage::Delivered),
            Some(Duration::from_millis(12))
        );
        assert_eq!((t.messages, t.envelopes.classical), (1, 1), "counted once");
    }

    #[test]
    fn traffic_with_the_mediator_is_set_aside() {
        let pickup = "https://didcomm.org/messagepickup/3.0/status-request";
        let t = tracks(&[
            step(
                "received",
                "c1",
                "alice",
                "mediator",
                json!({ "messageType": pickup }),
            ),
            step(
                "received",
                "c2",
                "bob",
                "mediator",
                json!({ "messageType": pickup }),
            ),
            step("received", "c3", "bob", "mediator", json!({})),
            step("stored", "c4", "mediator", "bob", json!({})),
        ]);
        assert_eq!(t.list(false).count(), 0);
        assert_eq!(t.list(true).count(), 4);
        assert_eq!(t.messages, 0, "none is a message");
        assert_eq!(t.envelopes, EnvelopeMix::default());
        assert_eq!(t.control_strip.total(Instant::now()), 4);
        assert_eq!(
            t.control_mix(Instant::now()),
            ControlMix {
                accounts: 2,
                kinds: vec![("status-request".into(), 2)],
            }
        );
    }

    #[test]
    fn a_refusal_is_shown_even_when_it_was_for_the_mediator() {
        let t = tracks(&[
            step("received", "r1", "alice", "mediator", json!({})),
            step(
                "refused",
                "r1",
                "alice",
                "mediator",
                json!({ "outcome": { "code": "limits.\u{1b}[31mqueue\u{202e}" } }),
            ),
        ]);
        assert_eq!(t.list(false).count(), 1);
        let (code, _) = only(&t).failure().unwrap().outcome.clone().unwrap();
        assert_eq!(code, "limits.[31mqueue", "no control characters");
        assert_eq!(t.waiting_and_failed(), (0, 1));
    }

    #[test]
    fn an_older_mediators_tsp_message_is_joined_by_accounts_and_size() {
        let tsp = |extra: serde_json::Value| {
            let mut v = json!({ "protocol": "tsp" });
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        let received = step(
            "received",
            "frame",
            "alice",
            "bob",
            tsp(json!({ "size": 100 })),
        );
        // 100 bytes are 134 characters of unpadded base64.
        let t = tracks(&[
            received.clone(),
            step(
                "stored",
                "text",
                "alice",
                "bob",
                tsp(json!({ "size": 134 })),
            ),
            step(
                "delivered",
                "text",
                "alice",
                "bob",
                tsp(json!({ "size": 134 })),
            ),
        ]);
        assert_eq!(only(&t).steps.len(), 3);
        assert_eq!(t.messages, 1);
        // Any other size is another message.
        let t = tracks(&[
            received,
            step(
                "stored",
                "text",
                "alice",
                "bob",
                tsp(json!({ "size": 135 })),
            ),
        ]);
        assert_eq!(t.list(true).count(), 2);
    }

    #[test]
    fn the_same_bytes_sent_twice_are_two_messages() {
        let t = tracks(&[
            step("received", "m", "a", "b", json!({})),
            step("received", "m", "a", "b", json!({})),
        ]);
        assert_eq!(t.list(true).count(), 2);
    }

    #[test]
    fn control_traffic_makes_room_before_messages_do() {
        let mut t = tracks(&[step("stored", "keep", "alice", "bob", json!({}))]);
        for i in 0..MAX_TRACKS + 50 {
            let e = step("received", &format!("c{i}"), "alice", "mediator", json!({}));
            t.record(&e, Instant::now());
        }
        assert_eq!(t.all.len(), MAX_TRACKS);
        assert_eq!(t.by_id.len(), MAX_TRACKS);
        assert_eq!(t.list(false).count(), 1, "the message is still held");
    }

    #[test]
    fn flows_count_each_direction_and_the_busiest_leads() {
        let t = tracks(&[
            step("stored", "1", "alice", "bob", json!({})),
            step("delivered", "1", "alice", "bob", json!({})),
            step("stored", "2", "alice", "bob", json!({})),
            step("stored", "3", "bob", "alice", json!({})),
        ]);
        let flows = t.flows();
        assert_eq!(flows.len(), 2);
        assert_eq!((flows[0].from, flows[0].messages), (Some("alice"), 2));
        assert_eq!(flows[0].waiting, 1);
        assert!(flows[1].last.between(Some("alice"), Some("bob")));
    }

    #[test]
    fn a_message_type_goes_by_its_short_name() {
        for (t, name) in [
            (
                "https://didcomm.org/messagepickup/3.0/status-request",
                "status-request",
            ),
            (
                "https://trusttasks.org/spec/messaging/stats/show/0.2",
                "stats/show",
            ),
            ("https://trusttasks.org/spec/acl/get/0.1#request", "acl/get"),
            ("odd", "odd"),
        ] {
            assert_eq!(kind_of(t), name);
        }
    }
}
