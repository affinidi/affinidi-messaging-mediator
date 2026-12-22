//! The live traffic monitor: its pane, the feed behind it, and how its
//! lines are drawn.

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use affinidi_messaging_mediator_admin::{
    AddressBook, ConnState, ConsoleError, MediatorConsole, MembershipEvent, MembershipFilter,
    MonitorEvent, MonitorFilter, MonitorUpdate, specs,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};
use tokio::sync::mpsc;

use super::format::{fit, fit_width, human_bytes, human_secs, label, time_of};
use super::state::State;
use super::track_view::{
    class_tag, protocol_tag, render_flow, render_messages, render_side, stage_color,
};
use super::tracks::{Track, Tracks};
use super::{App, Update};
use crate::tally::{EnvelopeMix, ProtocolMix, TrafficTally};

/// How long a note (batches lost, the connection back) stays above the
/// messages; the steps keep it for good.
const NOTICE: Duration = Duration::from_secs(60);

/// A feed this long without even a heartbeat (the mediator sends one every
/// 30 s) is taken as gone, the way a mediator restart leaves it, and replaced.
const MONITOR_SILENCE: Duration = Duration::from_secs(90);
/// First wait before resubscribing the monitor; it doubles up to the cap.
const RESUBSCRIBE: Duration = Duration::from_secs(2);
const RESUBSCRIBE_MAX: Duration = Duration::from_secs(30);
/// Monitor lines kept for scrolling back; older ones are dropped.
const MONITOR_LINES: usize = 2000;

/// One line of the monitor pane. Events are kept as they arrived and drawn
/// on each frame, so naming an account renames it in the lines already shown.
pub(crate) enum MonitorLine {
    Event(MonitorEvent),
    /// A mux member attached to or detached from a principal's connection.
    Membership(MembershipEvent),
    Note(Line<'static>),
    /// The feed was interrupted; one line however many attempts it takes.
    Retry {
        reason: String,
        attempts: u32,
    },
}

/// What the monitor shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum View {
    /// One row a message, its steps as a track.
    Messages,
    /// Every step as its own line, as it came.
    Steps,
    /// Who is sending to whom.
    Flow,
    /// Per-account totals.
    Totals,
}

impl View {
    const ALL: [Self; 4] = [Self::Messages, Self::Steps, Self::Flow, Self::Totals];

    fn name(self) -> &'static str {
        match self {
            Self::Messages => "messages",
            Self::Steps => "steps",
            Self::Flow => "flow",
            Self::Totals => "totals",
        }
    }

    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|v| *v == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
}

/// Two accounts, whichever way a message goes between them.
type Pair = (Option<String>, Option<String>);

/// The monitor pane.
pub(crate) struct MonitorPane {
    pub visible: bool,
    /// The monitor has the whole screen, with more of each message.
    pub full: bool,
    pub view: View,
    /// The traffic by message.
    pub tracks: Tracks,
    /// Show traffic with the mediator itself among the messages.
    pub show_control: bool,
    /// Show the messages between these two accounts only.
    pub only_pair: Option<Pair>,
    /// The selected message; `None` follows new traffic.
    pub selected: Option<u64>,
    /// The last message on screen while one is selected, so that new traffic
    /// does not move what is being read.
    window_end: Option<u64>,
    notice: Option<(Instant, Line<'static>)>,
    /// A feed task is running (the pane may still be resubscribing).
    pub running: bool,
    pub failures_only: bool,
    pub lines: VecDeque<MonitorLine>,
    pub dropped: u64,
    pub gaps: u64,
    pub last_seen: Option<Instant>,
    pub watching: String,
    /// Totals since the monitor (re)started.
    pub tally: TrafficTally,
    /// Lines scrolled back from the newest; 0 follows new traffic.
    pub back: usize,
    /// Rows the pane showed last frame: a page, for scrolling.
    pub page: usize,
    /// When the monitor resubscribes, while it's between feeds.
    pub retry_at: Option<Instant>,
    /// The feed reported the connection down, and not yet back.
    pub link_down: bool,
    /// Whether the open feed reports each arrival's envelope class; `None`
    /// until a feed is open.
    pub envelopes_reported: Option<bool>,
}

impl MonitorPane {
    pub fn new(mediator_hash: String) -> Self {
        Self {
            visible: false,
            full: false,
            view: View::Messages,
            tracks: Tracks::new(mediator_hash),
            show_control: false,
            only_pair: None,
            selected: None,
            window_end: None,
            notice: None,
            running: false,
            failures_only: false,
            lines: VecDeque::new(),
            dropped: 0,
            gaps: 0,
            last_seen: None,
            watching: String::new(),
            tally: TrafficTally::new(Instant::now()),
            back: 0,
            page: 0,
            retry_at: None,
            link_down: false,
            envelopes_reported: None,
        }
    }

    /// The messages the view lists, oldest first.
    pub fn rows(&self) -> Vec<u64> {
        self.tracks
            .list(self.show_control)
            .filter(|(_, t)| {
                self.only_pair
                    .as_ref()
                    .is_none_or(|(a, b)| t.between(a.as_deref(), b.as_deref()))
            })
            .map(|(serial, _)| serial)
            .collect()
    }

    /// Which of `rows` to show in `height` lines: the newest, or, with one
    /// selected, the lines shown last, moved only as far as it takes to keep
    /// the selected one among them.
    pub fn window(&mut self, rows: &[u64], height: usize) -> Range<usize> {
        let at = |serial: u64| rows.partition_point(|r| *r < serial);
        let end = match self.selected {
            None => rows.len(),
            Some(selected) => {
                let selected = at(selected).min(rows.len().saturating_sub(1));
                let end = self.window_end.map_or(rows.len(), |e| at(e) + 1);
                end.clamp(selected + 1, selected + height.max(1))
                    .max(height)
                    .min(rows.len())
            }
        };
        self.window_end = end.checked_sub(1).map(|i| rows[i]);
        end.saturating_sub(height)..end
    }

    pub fn selected_track(&self) -> Option<&Track> {
        self.tracks.get(self.selected?)
    }

    /// Move back `by` rows of what is shown (negative: towards the newest).
    /// Past the newest message it follows new traffic again.
    pub fn move_back(&mut self, by: i64) {
        if self.view != View::Messages {
            return self.scroll(by);
        }
        let rows = self.rows();
        let newest = rows.len() as i64 - 1;
        let at = match self.selected {
            // The first step back takes up the newest.
            None => newest + 1,
            Some(s) => rows.partition_point(|r| *r < s) as i64,
        };
        let to = at.saturating_sub(by);
        self.selected = (newest >= 0 && to <= newest).then(|| rows[to.max(0) as usize]);
    }

    /// Follow new traffic.
    pub fn follow(&mut self) {
        self.back = 0;
        self.selected = None;
    }

    pub fn set_view(&mut self, view: View) {
        self.view = view;
        self.follow();
    }

    /// List only the messages between the selected one's two accounts, or
    /// everyone's again.
    pub fn toggle_pair(&mut self) {
        self.only_pair = match self.only_pair {
            Some(_) => None,
            None => self
                .selected_track()
                .map(|t| (t.from.clone(), t.to.clone())),
        };
    }

    /// Whether the picture changes with time alone.
    pub fn moving(&self, now: Instant) -> bool {
        self.visible && self.view == View::Flow && self.tracks.pulsing(now)
    }

    /// The last note, while it is recent.
    pub fn recent_notice(&self, now: Instant) -> Option<Line<'static>> {
        self.notice
            .as_ref()
            .filter(|(at, _)| now.duration_since(*at) < NOTICE)
            .map(|(_, line)| line.clone())
    }

    /// Scroll `by` lines towards older traffic (negative: newer).
    pub fn scroll(&mut self, by: i64) {
        let oldest = self.lines.len().saturating_sub(self.page.max(1));
        let back = (self.back as i64).saturating_add(by);
        self.back = back.clamp(0, oldest as i64) as usize;
    }

    /// Add a line: a view scrolled back stays on what it shows, and the
    /// oldest lines go past the limit.
    pub fn push(&mut self, line: MonitorLine) {
        self.lines.push_back(line);
        if self.back > 0 {
            self.back += 1;
        }
        while self.lines.len() > MONITOR_LINES {
            self.lines.pop_front();
        }
        self.scroll(0);
    }

    /// A coloured note line (kept even while the pane is hidden).
    pub fn note(&mut self, text: String, color: Color) {
        let line = Line::styled(text, Style::default().fg(color));
        self.notice = Some((Instant::now(), line.clone()));
        self.push(MonitorLine::Note(line));
    }

    /// The feed is between subscriptions: one line, counting the attempts.
    pub fn retrying(&mut self, reason: String, after: Duration) {
        self.retry_at = Some(Instant::now() + after);
        let attempts = match self.lines.back() {
            Some(MonitorLine::Retry { attempts, .. }) => {
                let n = *attempts;
                self.lines.pop_back();
                n + 1
            }
            _ => 1,
        };
        self.notice = Some((Instant::now(), retry_line(&reason, attempts)));
        self.push(MonitorLine::Retry { reason, attempts });
    }
}

impl App {
    pub(crate) fn toggle_monitor(&mut self) {
        self.s.monitor.visible = !self.s.monitor.visible;
        if self.s.monitor.visible {
            self.start_monitor();
        } else {
            self.s.monitor.full = false;
            self.stop_monitor();
        }
    }

    /// Give the monitor the whole screen, opening it if it is closed, or
    /// give the screen back.
    pub(crate) fn toggle_full_monitor(&mut self) {
        if !self.s.monitor.visible {
            self.toggle_monitor();
            self.s.monitor.full = true;
        } else {
            self.s.monitor.full = !self.s.monitor.full;
        }
    }

    pub(crate) fn stop_monitor(&mut self) {
        if let Some(task) = self.monitor_task.take() {
            // Dropping the feed inside the task unsubscribes.
            task.abort();
        }
        self.s.monitor.running = false;
    }

    pub(crate) fn start_monitor(&mut self) {
        self.stop_monitor();
        let s = &mut self.s;
        // New subscription, new totals.
        s.monitor.tally = TrafficTally::new(Instant::now());
        s.monitor.tracks.restart();
        s.monitor.envelopes_reported = None;
        let one = match (&s.target, s.tab) {
            (Some(t), super::Tab::Account) => Some(t.clone()),
            _ => None,
        };
        s.monitor.watching = match (&one, s.session.admin()) {
            (Some(d), _) => format!("account {}", label(&s.book, d)),
            (None, true) => "all traffic".into(),
            (None, false) => "your traffic".into(),
        };
        let filter = monitor_filter(one.as_deref(), s.monitor.failures_only);
        // Mux members attaching and detaching too, for an administrator
        // watching everything (they are not failures, nor one account's
        // traffic).
        let membership = (s.session.admin()
            && one.is_none()
            && !s.monitor.failures_only
            && self.console.serves_mux_admin())
        .then(MembershipFilter::default);
        s.monitor.retry_at = None;
        s.monitor.running = true;
        let (console, tx) = (self.console.clone(), self.tx.clone());
        self.monitor_task = Some(tokio::spawn(watch(console, filter, membership, tx)));
    }

    /// This console's own requests to the mediator, and the clean-up of their
    /// replies. From mediator 0.28.22 the mediator leaves all of that out
    /// itself. Before that, a `received` event carried no recipient and a
    /// `deleted` event no sender, so the console's own polling showed through;
    /// this filter keeps the pane clean on those mediators.
    fn is_own_console_traffic(&self, e: &MonitorEvent) -> bool {
        use specs::monitor::event::v0_4::TrafficStage;
        let me = self.s.session.did_hash.as_str();
        let from = e.from.as_deref().map(String::as_str);
        let to = e.to.as_deref().map(String::as_str);
        let own_request = from == Some(me) && to.is_none_or(|to| to == self.mediator_hash);
        let own_reply_cleanup =
            e.stage == TrafficStage::Deleted && to == Some(me) && from.is_none();
        own_request || own_reply_cleanup
    }

    pub(crate) fn monitor_update(&mut self, update: MonitorUpdate) {
        // The connection's state comes from this side, not the mediator: it
        // says nothing about whether the tap is alive.
        match update {
            MonitorUpdate::Disconnected => {
                self.s.monitor.link_down = true;
                return;
            }
            MonitorUpdate::Reconnected => {
                self.s.monitor.link_down = false;
                return;
            }
            _ => {}
        }
        self.s.monitor.last_seen = Some(Instant::now());
        self.s.monitor.retry_at = None;
        match update {
            MonitorUpdate::Events { events, dropped } => {
                self.s.monitor.dropped += dropped;
                for e in events {
                    if !self.is_own_console_traffic(&e) {
                        self.s.monitor.tally.record(&e, Instant::now());
                        self.s.monitor.tracks.record(&e, Instant::now());
                        self.s.monitor.push(MonitorLine::Event(e));
                    }
                }
            }
            MonitorUpdate::Membership { events, dropped } => {
                self.s.monitor.dropped += dropped;
                for e in events {
                    self.s.monitor.push(MonitorLine::Membership(e));
                }
            }
            MonitorUpdate::Gap { missing } => {
                self.s.monitor.gaps += missing;
                self.s.monitor.note(
                    format!("── {missing} batch(es) lost in transit ──"),
                    Color::Yellow,
                );
            }
            // `Ended` never arrives here from the console's own feed: `watch`
            // turns it into a resubscribe (`Update::MonitorRetrying`). A host
            // feeding updates of its own gets the same: a note, and the pane
            // keeps its state.
            MonitorUpdate::Ended(reason) => self
                .s
                .monitor
                .note(format!("── monitor ended: {reason} ──"), Color::Red),
            _ => {}
        }
    }
}

/// The traffic filter: one account's traffic, or everything this session
/// may see; failures only when asked.
fn monitor_filter(did_hash: Option<&str>, failures_only: bool) -> MonitorFilter {
    use specs::monitor::subscribe::v0_3::Vid;
    let mut filter = MonitorFilter::default();
    filter.dids = did_hash
        .and_then(|d| d.parse::<Vid>().ok())
        .map(|d| vec![d]);
    filter.failures_only = failures_only.then_some(true);
    filter
}

/// The monitor's feed, kept up for as long as the pane is open: a feed that
/// ends (its lease renewal failed, say, with the connection down) or goes
/// silent is replaced, after a backoff. Only a refusal stops it, since asking
/// again would get the same answer.
///
/// `membership` adds mux membership events; a mediator that doesn't serve
/// them (one that predates them, its version unknown) gets the traffic feed
/// alone rather than no feed.
async fn watch(
    console: Arc<MediatorConsole>,
    filter: MonitorFilter,
    mut membership: Option<MembershipFilter>,
    tx: mpsc::UnboundedSender<Update>,
) {
    let mut failures = 0;
    loop {
        let opened = console
            .monitor_with(filter.clone(), membership.clone())
            .await;
        let reason = match opened {
            Err(e) if membership.is_some() && e.is_unsupported() => {
                membership = None;
                continue;
            }
            opened => opened,
        };
        let reason = match reason {
            Ok(mut feed) => {
                // Once per feed, before its first update: an older mediator's
                // feed reports no class, which is not "unknown".
                let opened = Update::MonitorOpened {
                    reports_envelopes: feed.reports_envelopes(),
                };
                if tx.send(opened).is_err() {
                    return;
                }
                loop {
                    match tokio::time::timeout(MONITOR_SILENCE, feed.next()).await {
                        Ok(Some(MonitorUpdate::Ended(reason))) => break reason,
                        Ok(Some(update)) => {
                            failures = 0;
                            if tx.send(Update::Monitor(update)).is_err() {
                                return;
                            }
                        }
                        Ok(None) => break "the feed closed".to_string(),
                        Err(_) => {
                            break format!(
                                "nothing from the mediator for {}s",
                                MONITOR_SILENCE.as_secs()
                            );
                        }
                    }
                }
                // Dropping the feed on the way out unsubscribes it.
            }
            Err(e) if stops_the_monitor(&e) => {
                let _ = tx.send(Update::MonitorFailed(e));
                return;
            }
            Err(e) => e.to_string(),
        };
        let after = resubscribe_after(failures);
        failures += 1;
        if tx.send(Update::MonitorRetrying { reason, after }).is_err() {
            return;
        }
        tokio::time::sleep(after).await;
    }
}

/// A subscribe the mediator (or the console, knowing its answer) turned
/// down for good: asking again gets the same answer.
fn stops_the_monitor(e: &ConsoleError) -> bool {
    e.is_refusal() && !e.is_transient()
}

/// How long to wait before the next subscribe, after `failures` in a row.
fn resubscribe_after(failures: u32) -> Duration {
    RESUBSCRIBE
        .saturating_mul(2u32.saturating_pow(failures.min(8)))
        .min(RESUBSCRIBE_MAX)
}

/// Draw the monitor pane. Writes back only the page height, for scrolling.
pub(crate) fn render(f: &mut Frame, area: Rect, s: &mut State) {
    let m = &s.monitor;
    let alive = match (m.running, m.last_seen) {
        (false, _) => Span::styled("○ stopped", Style::default().fg(Color::Red)),
        // Said as it happens, not after a silence.
        (true, _) if m.link_down || s.link == Some(ConnState::Disconnected) => {
            Span::styled("✗ connection down", Style::default().fg(Color::Red))
        }
        (true, _) if let Some(at) = m.retry_at => Span::styled(
            format!(
                "↻ resubscribing in {}s",
                at.saturating_duration_since(Instant::now()).as_secs()
            ),
            Style::default().fg(Color::Yellow),
        ),
        (true, Some(t)) if t.elapsed() < Duration::from_secs(45) => {
            Span::styled("● live", Style::default().fg(Color::Green))
        }
        (true, Some(_)) => Span::styled("● silent", Style::default().fg(Color::Yellow)),
        (true, None) => Span::styled("◌ connecting", Style::default().fg(Color::DarkGray)),
    };
    let now = Instant::now();
    let tally = &m.tally;
    // The mix is of messages between accounts: the control traffic would
    // drown it.
    let tracks = &m.tracks;
    let title = Line::from(vec![
        Span::raw(format!(" Traffic — {} ", m.watching)),
        Span::styled(
            format!("[{}] ", m.view.name()),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        alive,
        Span::styled(
            format!(
                "  {} messages · {} arrivals, {:.1}/s · {}",
                tracks.messages,
                tally.messages,
                tally.rate_now(now),
                human_secs(Some(now.duration_since(tally.started()).as_secs())),
            ),
            Style::default().fg(Color::Cyan),
        ),
        Span::styled(
            if m.failures_only {
                "  failures only"
            } else {
                ""
            },
            Style::default().fg(Color::Red),
        ),
        Span::styled(
            if m.only_pair.is_some() {
                "  one conversation"
            } else {
                ""
            },
            Style::default().fg(Color::Yellow),
        ),
        Span::raw(" "),
    ]);
    // The mix goes on the bottom edge: on one top line with the rate it was
    // wider than the pane, and the post-quantum share — what this pane is
    // read for — was the part cut off. Protection first, then protocols.
    let mix = Line::from(vec![
        Span::styled(
            envelope_mix(&tracks.envelopes, m.envelopes_reported),
            Style::default().fg(Color::Green),
        ),
        Span::styled(
            protocol_mix(&tracks.protocols),
            Style::default().fg(Color::Blue),
        ),
        Span::raw(format!(" dropped {}  lost {} ", m.dropped, m.gaps)),
    ]);
    let mut block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .title_bottom(mix.left_aligned());
    // On the bottom edge: the title is often wider than the pane.
    let newer = match m.view {
        View::Messages => m.selected.map(|s| {
            let rows = m.rows();
            rows.len() - rows.partition_point(|r| *r <= s)
        }),
        View::Steps => (m.back > 0).then_some(m.back),
        View::Flow | View::Totals => None,
    };
    if let Some(newer) = newer {
        block = block.title_bottom(
            Line::styled(
                format!(" ⏸ {newer} newer · End to follow "),
                Style::default().fg(Color::Black).bg(Color::Yellow),
            )
            .right_aligned(),
        );
    }
    let inner = block.inner(area);
    match m.view {
        View::Totals => return render_totals(f, area, s, block, now),
        View::Flow => {
            f.render_widget(block, area);
            return render_flow(f, inner, s, now);
        }
        View::Messages => {
            f.render_widget(block, area);
            // Beside the list where there is room for both.
            if s.monitor.full && inner.width >= 130 {
                let [list, side] =
                    Layout::horizontal([Constraint::Min(80), Constraint::Length(60)]).areas(inner);
                render_messages(f, list, s, now);
                render_side(f, side, s, now);
            } else if s.monitor.full && s.monitor.selected.is_some() && inner.height >= 36 {
                let [list, side] =
                    Layout::vertical([Constraint::Min(12), Constraint::Length(22)]).areas(inner);
                render_messages(f, list, s, now);
                render_side(f, side, s, now);
            } else {
                render_messages(f, inner, s, now);
            }
            return;
        }
        View::Steps => {}
    }
    let height = inner.height as usize;
    // Sender and recipient as aligned columns, sharing what the fixed
    // columns (time, stage, protocol, channel, size) leave.
    const FIXED: u16 = 8 + 3 + 10 + 10 + 10 + 3 + 6;
    let name_w = (inner.width.saturating_sub(FIXED) / 2).clamp(14, 32) as usize; // a short hash is 13
    let back = m.back.min(m.lines.len().saturating_sub(height));
    let skip = m.lines.len().saturating_sub(height + back);
    let lines: Vec<Line> = m
        .lines
        .iter()
        .skip(skip)
        .take(height)
        .map(|l| match l {
            MonitorLine::Event(e) => event_line(e, &s.book, name_w),
            MonitorLine::Membership(e) => membership_line(e, &s.book, name_w),
            MonitorLine::Note(line) => line.clone(),
            MonitorLine::Retry { reason, attempts } => retry_line(reason, *attempts),
        })
        .collect();
    f.render_widget(Paragraph::new(lines).block(block), area);
    s.monitor.page = height;
}

/// The feed's interruption, the count ahead of the reason, which is often a
/// long error the pane cuts off.
fn retry_line(reason: &str, attempts: u32) -> Line<'static> {
    Line::styled(
        match attempts {
            1 => format!("── monitor interrupted: {reason} ──"),
            n => format!("── monitor interrupted ×{n}: {reason} ──"),
        },
        Style::default().fg(Color::Yellow),
    )
}

/// The monitor's per-account totals: the busiest accounts since it started.
fn render_totals(f: &mut Frame, area: Rect, s: &State, block: Block, now: Instant) {
    let top = s.monitor.tally.top(area.height.saturating_sub(3) as usize);
    let names: Vec<String> = top.iter().map(|(h, _)| label(&s.book, h)).collect();
    let rows: Vec<Row> = top
        .iter()
        .zip(&names)
        .map(|((_, a), name)| {
            Row::new(vec![
                Cell::from(name.clone()),
                Cell::from(a.sent.to_string()),
                Cell::from(a.addressed.to_string()),
                Cell::from(a.delivered.to_string()),
                Cell::from(a.refused.to_string()).style(if a.refused > 0 {
                    Style::default().fg(Color::Red)
                } else {
                    Style::default()
                }),
                Cell::from(human_bytes(Some(a.bytes))),
                Cell::from(human_secs(a.last.map(|t| now.duration_since(t).as_secs()))),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(fit_width(&names, 14, 32)),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Fill(1),
        ],
    )
    .header(
        Row::new(vec![
            "account",
            "sent",
            "to it",
            "delivered",
            "refused",
            "bytes",
            "last",
        ])
        .style(Style::default().add_modifier(Modifier::BOLD)),
    )
    .block(block);
    f.render_widget(table, area);
}

/// The wire mix of what arrived: TSP's share, and the counts behind it.
/// Empty until something has arrived — a share of nothing is not 0%.
fn protocol_mix(mix: &ProtocolMix) -> String {
    let Some(share) = mix.tsp_share() else {
        return String::new();
    };
    // Each protocol once, TSP's share beside its count ("tsp 4 (14%)").
    let mut parts = Vec::new();
    if mix.tsp > 0 {
        parts.push(format!("tsp {} ({share:.0}%)", mix.tsp));
    }
    for (name, n) in [
        ("didcomm", mix.didcomm),
        ("v1", mix.didcomm_v1),
        ("other", mix.other),
    ] {
        if n > 0 {
            parts.push(format!("{name} {n}"));
        }
    }
    format!("  {} ", parts.join(" · "))
}

/// How what arrived was protected: the hybrid post-quantum share of the
/// classified arrivals, and the counts behind it. Unclassified arrivals are
/// shown apart, never counted as classical. A feed from a mediator that does
/// not report the class says so instead of showing a share of nothing.
fn envelope_mix(mix: &EnvelopeMix, reported: Option<bool>) -> String {
    match reported {
        Some(false) => return "  pq n/a (mediator < 0.64) ".into(),
        None => return String::new(),
        Some(true) => {}
    }
    let Some(share) = mix.pq_share() else {
        return if mix.unknown > 0 {
            format!("  pq ? (unknown {}) ", mix.unknown)
        } else {
            String::new()
        };
    };
    // The hybrid count carries the share ("pq 1 (25%)"), shown even at 0.
    let mut parts = vec![format!("pq {} ({share:.0}%)", mix.pq_hybrid)];
    for (name, n) in [
        ("classical", mix.classical),
        ("plain", mix.unencrypted),
        ("unknown", mix.unknown),
    ] {
        if n > 0 {
            parts.push(format!("{name} {n}"));
        }
    }
    let kems: Vec<String> = [("1024", mix.mlkem1024), ("768", mix.mlkem768)]
        .into_iter()
        .filter(|(_, n)| *n > 0)
        .map(|(k, n)| format!("{k}:{n}"))
        .collect();
    if !kems.is_empty() {
        parts.push(format!("ml-kem {}", kems.join(" ")));
    }
    format!("  {} ", parts.join(" · "))
}

/// An event's envelope class as a fixed-width tag, coloured by strength:
/// blank where the event carries none.
fn envelope_tag(e: &MonitorEvent) -> Span<'static> {
    let (tag, color) = class_tag(e.envelope, e.pq_kem);
    Span::styled(format!("{tag:<8}"), Style::default().fg(color))
}

/// One monitor event as a coloured line.
pub(crate) fn event_line(e: &MonitorEvent, book: &AddressBook, name_w: usize) -> Line<'static> {
    use specs::monitor::event::v0_4::TrafficDirection;
    let color = stage_color(e.stage);
    let (wire, wire_color) = protocol_tag(e.protocol);
    let arrow = match e.direction {
        TrafficDirection::Inbound => "▶",
        TrafficDirection::Outbound => "◀",
        _ => "·",
    };
    let who = |v: &Option<specs::monitor::event::v0_4::Vid>| {
        v.as_deref().map_or("·".into(), |h| label(book, h))
    };
    let mut spans = vec![
        Span::styled(
            time_of(&e.occurred_at),
            Style::default().fg(Color::DarkGray),
        ),
        Span::raw(format!(" {arrow} ")),
        Span::styled(
            format!("{:<9}", e.stage.to_string()),
            Style::default().fg(color),
        ),
        Span::styled(format!(" {wire:<9} "), Style::default().fg(wire_color)),
        Span::raw(format!("{:<9} ", e.channel.to_string())),
        envelope_tag(e),
        Span::raw(format!(
            "{} → {} ",
            fit(&who(&e.from), name_w),
            fit(&who(&e.to), name_w)
        )),
        Span::styled(human_bytes(e.size), Style::default().fg(Color::DarkGray)),
    ];
    if let Some(outcome) = &e.outcome {
        spans.push(Span::styled(
            format!("  {}", outcome.code.as_str()),
            Style::default().fg(Color::Red),
        ));
    }
    Line::from(spans)
}

/// One mux membership change as a monitor line: who attached to or
/// detached from whose connection, how and why.
pub(crate) fn membership_line(
    e: &MembershipEvent,
    book: &AddressBook,
    name_w: usize,
) -> Line<'static> {
    use specs::monitor::event::v0_4::MembershipChange;
    let (arrow, color) = match e.change {
        MembershipChange::Attached => ("⊕", Color::Green),
        MembershipChange::Detached => ("⊖", Color::Yellow),
        _ => ("·", Color::Reset),
    };
    Line::from(vec![
        Span::styled(
            time_of(&e.occurred_at),
            Style::default().fg(Color::DarkGray),
        ),
        Span::raw(format!(" {arrow} ")),
        Span::styled(
            format!("{:<9}", e.change.to_string()),
            Style::default().fg(color),
        ),
        Span::raw(format!(" {:<9} {:<9} ", "mux", e.wire.to_string())),
        Span::raw(format!(
            "{} ⇢ {} ",
            fit(&label(book, &e.member), name_w),
            fit(&label(book, &e.principal), name_w),
        )),
        Span::styled(
            format!("{} {}", e.source, e.reason),
            Style::default().fg(Color::Magenta),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pq_share_says_unreported_and_unknown_apart_from_classical() {
        let mut mix = EnvelopeMix::default();
        assert_eq!(envelope_mix(&mix, None), "", "no feed yet");
        assert_eq!(
            envelope_mix(&mix, Some(false)),
            "  pq n/a (mediator < 0.64) "
        );
        assert_eq!(envelope_mix(&mix, Some(true)), "", "nothing arrived");
        mix.unknown = 2;
        assert_eq!(envelope_mix(&mix, Some(true)), "  pq ? (unknown 2) ");
        mix.pq_hybrid = 1;
        mix.mlkem1024 = 1;
        mix.classical = 3;
        assert_eq!(
            envelope_mix(&mix, Some(true)),
            "  pq 1 (25%) · classical 3 · unknown 2 · ml-kem 1024:1 "
        );
    }

    #[test]
    fn each_event_is_tagged_by_its_envelope_class() {
        let base = serde_json::json!({
            "stage": "received", "protocol": "didcomm", "channel": "rest",
            "direction": "inbound", "occurredAt": "2026-09-21T10:00:00Z",
        });
        let tag = |extra: serde_json::Value| {
            let mut v = base.clone();
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            envelope_tag(&event(v)).content.trim_end().to_string()
        };
        assert_eq!(
            tag(serde_json::json!({ "envelope": "pqHybrid", "pqKem": "mlkem1024" })),
            "PQ-1024"
        );
        assert_eq!(
            tag(serde_json::json!({ "envelope": "pqHybrid", "pqKem": "mlkem768" })),
            "PQ-768"
        );
        assert_eq!(
            tag(serde_json::json!({ "envelope": "classical" })),
            "classic"
        );
        assert_eq!(
            tag(serde_json::json!({ "envelope": "unencrypted" })),
            "plain"
        );
        assert_eq!(tag(serde_json::json!({})), "", "no class, no tag");
    }

    fn event(v: serde_json::Value) -> MonitorEvent {
        serde_json::from_value(v).expect("a monitor event")
    }

    fn text(line: &Line) -> String {
        line.spans.iter().map(|s| s.content.to_string()).collect()
    }

    #[test]
    fn resubscribing_backs_off_to_a_ceiling() {
        let waits: Vec<u64> = (0..6).map(|n| resubscribe_after(n).as_secs()).collect();
        assert_eq!(waits, [2, 4, 8, 16, 30, 30]);
        assert_eq!(resubscribe_after(u32::MAX), RESUBSCRIBE_MAX);
    }

    #[test]
    fn only_a_lasting_refusal_stops_the_monitor() {
        assert!(stops_the_monitor(&ConsoleError::Refused {
            code: "e.p.req.unauthorized".into(),
            comment: "no".into(),
            current_epoch: None,
        }));
        assert!(stops_the_monitor(&ConsoleError::NotPermitted("monitor")));
        assert!(!stops_the_monitor(&ConsoleError::connect(
            "resolving",
            "dns error"
        )));
        assert!(!stops_the_monitor(&ConsoleError::Timeout {
            operation: "messaging/monitor/subscribe",
            after: Duration::from_secs(30),
        }));
    }

    #[test]
    fn a_named_account_shows_by_its_name_and_others_by_short_hash() {
        let alice = "did:example:alice";
        let mut book = AddressBook::new();
        book.insert(alice, "alice");
        let bob_hash = sha256::digest("did:example:bob");
        let line = event_line(
            &event(serde_json::json!({
                "occurredAt": "2026-09-21T10:00:00Z", "direction": "inbound", "stage": "stored",
                "channel": "rest", "protocol": "didcomm",
                "from": sha256::digest(alice), "to": bob_hash,
            })),
            &book,
            14,
        );
        let text = text(&line);
        // Aligned: the sender is padded to the column width.
        assert!(text.contains("alice          → "), "{text}");
        assert!(
            text.contains(&super::super::format::short(&bob_hash)),
            "{text}"
        );
    }

    #[test]
    fn a_refusal_event_shows_its_code_in_red() {
        let line = event_line(
            &event(serde_json::json!({
                "occurredAt": "2026-09-21T10:00:00Z", "direction": "inbound", "stage": "refused",
                "channel": "rest", "protocol": "tsp", "from": "a", "size": 10,
                "outcome": { "code": "authorization.send" },
            })),
            &AddressBook::new(),
            14,
        );
        let shown = text(&line);
        assert!(shown.contains("refused") && shown.contains("authorization.send"));
        assert!(line.spans.iter().any(|s| s.style.fg == Some(Color::Red)));
    }

    #[test]
    fn a_membership_event_shows_who_joined_whom_and_why() {
        let e: MembershipEvent = serde_json::from_value(serde_json::json!({
            "occurredAt": "2026-09-21T10:11:12Z", "change": "detached",
            "member": "abcdef0123456789", "principal": "0123456789abcdef",
            "reason": "admin", "source": "grant", "wire": "tsp",
        }))
        .expect("a membership event");
        let shown = text(&membership_line(&e, &AddressBook::new(), 14));
        assert!(shown.contains("⊖ detached"), "{shown}");
        assert!(shown.contains("tsp"), "{shown}");
        assert!(shown.contains("grant admin"), "{shown}");
    }

    #[test]
    fn the_filter_names_one_account_or_none() {
        let one = monitor_filter(Some("abc"), true);
        assert_eq!(
            serde_json::to_value(&one).unwrap(),
            serde_json::json!({ "dids": ["abc"], "failuresOnly": true })
        );
        let all = monitor_filter(None, false);
        assert_eq!(serde_json::to_value(&all).unwrap(), serde_json::json!({}));
    }
}
