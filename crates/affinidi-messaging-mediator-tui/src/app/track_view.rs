//! How the monitor draws messages: each as a track that fills in as the
//! mediator handles it, the flow between accounts, and one message in detail.
//!
//! One colour per step, the same in every view ([`stage_color`]). Each step
//! also has its own glyph or place, so nothing is said by colour alone.

use std::time::{Duration, Instant};

use affinidi_messaging_mediator_admin::AddressBook;
use affinidi_messaging_mediator_admin::specs::monitor::event::v0_4::{
    EnvelopeProtection, PqKem, TrafficChannel, TrafficStage, WireProtocol,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use super::format::{fit, fit_width, human_bytes, human_secs, label, short, time_ms, time_of};
use super::monitor::MonitorPane;
use super::state::State;
use super::tracks::{Flow, LATE, PULSE, Progress, Track, kind_of};
use crate::quota::ColorDepth;

/// A step's colour, wherever the monitor shows it.
pub(crate) fn stage_color(stage: TrafficStage) -> Color {
    match stage {
        TrafficStage::Received => Color::Cyan,
        TrafficStage::Stored => Color::Blue,
        TrafficStage::Delivered => Color::Green,
        TrafficStage::Forwarded => Color::LightGreen,
        TrafficStage::Deleted => Color::Magenta,
        TrafficStage::Refused | TrafficStage::Expired | TrafficStage::Purged => Color::Red,
        _ => Color::Reset,
    }
}

/// A protocol's colour and short name.
pub(crate) fn protocol_tag(p: WireProtocol) -> (&'static str, Color) {
    match p {
        WireProtocol::Tsp => ("tsp", Color::LightBlue),
        WireProtocol::Didcomm => ("didcomm", Color::LightMagenta),
        WireProtocol::DidcommV1 => ("v1", Color::LightYellow),
        _ => ("other", Color::DarkGray),
    }
}

/// An envelope class, as a tag coloured by strength; empty when unknown.
pub(crate) fn class_tag(
    envelope: Option<EnvelopeProtection>,
    kem: Option<PqKem>,
) -> (&'static str, Color) {
    match (envelope, kem) {
        (Some(EnvelopeProtection::PqHybrid), Some(PqKem::Mlkem1024)) => ("PQ-1024", Color::Green),
        (Some(EnvelopeProtection::PqHybrid), Some(PqKem::Mlkem768)) => ("PQ-768", Color::Green),
        (Some(EnvelopeProtection::PqHybrid), _) => ("PQ", Color::Green),
        (Some(EnvelopeProtection::Classical), _) => ("classic", Color::Yellow),
        (Some(EnvelopeProtection::Unencrypted), _) => ("plain", Color::Red),
        _ => ("", Color::Reset),
    }
}

/// An account's own colour, so its rows can be picked out: muted, to leave
/// the bright ones to the steps. Only where the terminal has them.
fn account_color(hash: Option<&str>, depth: ColorDepth) -> Color {
    const MUTED: [u8; 8] = [180, 110, 152, 174, 146, 109, 216, 187];
    match (hash, depth) {
        (Some(h), ColorDepth::TrueColor | ColorDepth::Indexed256) => {
            let sum: usize = h.bytes().map(usize::from).sum();
            Color::Indexed(MUTED[sum % MUTED.len()])
        }
        _ => Color::Reset,
    }
}

fn fg(color: Color) -> Style {
    Style::default().fg(color)
}

fn dim() -> Style {
    fg(Color::DarkGray)
}

fn bold() -> Style {
    Style::default().add_modifier(Modifier::BOLD)
}

/// A wait or a transit time: `12ms`, `1.4s`, `3m`.
fn span_of(d: Duration) -> String {
    match d.as_millis() {
        ms if ms < 1_000 => format!("{ms}ms"),
        ms if ms < 10_000 => format!("{:.1}s", ms as f64 / 1_000.0),
        _ => human_secs(Some(d.as_secs())),
    }
}

/// The four stations of a message, joined: received, stored, handed over,
/// collected. Seven columns.
fn track_spans(t: &Track, now: Instant) -> Vec<Span<'static>> {
    use TrafficStage as S;
    let progress = t.progress();
    let out = if t.has(S::Forwarded) {
        S::Forwarded
    } else {
        S::Delivered
    };
    let stations = [S::Received, S::Stored, out, S::Deleted];
    let reached = stations.map(|s| t.step(s).is_some_and(|s| s.outcome.is_none()));
    let last = reached.iter().rposition(|r| *r);
    let relayed = progress == Progress::Relayed;
    // Where the message stopped, if it did.
    let failed_at = progress
        .is_failure()
        .then(|| last.map_or(0, |l| (l + 1).min(3)));
    let mut spans = Vec::with_capacity(7);
    for (i, stage) in stations.into_iter().enumerate() {
        let failed_here = failed_at == Some(i);
        // Relayed on: collecting it is the next mediator's to see.
        let past_the_end = failed_at.is_some_and(|f| i > f) || (relayed && i == 3);
        if i > 0 {
            spans.push(if past_the_end {
                Span::raw(" ")
            } else if failed_here {
                Span::styled("━", fg(Color::Red))
            } else if last.is_some_and(|l| i <= l) {
                Span::styled("━", fg(stage_color(stage)))
            } else {
                Span::styled("┄", dim())
            });
        }
        spans.push(if past_the_end {
            Span::raw(" ")
        } else if failed_here {
            Span::styled("✗", fg(Color::Red).add_modifier(Modifier::BOLD))
        } else if reached[i] {
            let glyph = match stage {
                S::Deleted => "✓",
                S::Forwarded => "◆",
                _ => "●",
            };
            Span::styled(glyph, fg(stage_color(stage)))
        } else if last.is_some_and(|l| i < l) {
            // It got past here before the monitor was watching.
            Span::styled("○", dim())
        } else if last.is_some_and(|l| i == l + 1) && progress == Progress::Waiting {
            Span::styled("○", fg(waiting_color(t, now)))
        } else {
            Span::styled("○", dim())
        });
    }
    spans
}

fn waiting_color(t: &Track, now: Instant) -> Color {
    if t.waiting(now).is_some_and(|w| w >= LATE) {
        Color::LightRed
    } else {
        Color::Yellow
    }
}

/// Where the message has got to, in words, and in what colour.
fn status(t: &Track, now: Instant) -> (String, Color) {
    use TrafficStage as S;
    let after = |s| {
        t.until(s)
            .map_or(String::new(), |d| format!(" {}", span_of(d)))
    };
    match t.progress() {
        Progress::Arrived => ("received".into(), stage_color(S::Received)),
        Progress::Waiting => (
            format!(
                "waiting {}",
                human_secs(t.waiting(now).map(|w| w.as_secs()))
            ),
            waiting_color(t, now),
        ),
        Progress::Delivered => (
            format!("delivered{}", after(S::Delivered)),
            stage_color(S::Delivered),
        ),
        Progress::Relayed => (
            format!("relayed{}", after(S::Forwarded)),
            stage_color(S::Forwarded),
        ),
        Progress::Done => (
            format!("collected{}", after(S::Delivered)),
            stage_color(S::Deleted),
        ),
        Progress::Removed => ("deleted".into(), stage_color(S::Deleted)),
        Progress::Refused => (
            t.failure()
                .and_then(|s| s.outcome.as_ref())
                .map_or("refused".into(), |(code, _)| code.clone()),
            Color::Red,
        ),
        Progress::Expired => ("expired".into(), Color::Red),
        Progress::Purged => ("queue purged".into(), Color::Red),
    }
}

/// What the glyphs mean, on one line.
fn legend() -> Line<'static> {
    let mut spans = Vec::new();
    for (glyph, word, color) in [
        ("●", "received", stage_color(TrafficStage::Received)),
        ("●", "stored", stage_color(TrafficStage::Stored)),
        ("●", "delivered", stage_color(TrafficStage::Delivered)),
        ("✓", "collected", stage_color(TrafficStage::Deleted)),
        ("○", "waiting", Color::Yellow),
        ("✗", "refused", Color::Red),
    ] {
        spans.push(Span::styled(format!(" {glyph} "), fg(color)));
        spans.push(Span::styled(word, fg(color)));
    }
    Line::from(spans)
}

/// How to read the message view, in full.
pub(crate) fn guide() -> Vec<Line<'static>> {
    let row = |glyph: &'static str, word: &'static str, color, says: &'static str| {
        Line::from(vec![
            Span::styled(format!(" {glyph} "), fg(color)),
            Span::styled(format!("{word:<10}"), fg(color)),
            Span::raw(says),
        ])
    };
    let stage = stage_color;
    vec![
        Line::styled("How to read a message", bold()),
        Line::raw("Each row is one message. Its track fills in, left to"),
        Line::raw("right, as the mediator handles it:"),
        row(
            "●",
            "received",
            stage(TrafficStage::Received),
            "taken in from the sender",
        ),
        row(
            "●",
            "stored",
            stage(TrafficStage::Stored),
            "put in the recipient's queue",
        ),
        row(
            "●",
            "delivered",
            stage(TrafficStage::Delivered),
            "handed to the recipient",
        ),
        row(
            "◆",
            "relayed",
            stage(TrafficStage::Forwarded),
            "or handed to another mediator",
        ),
        row(
            "✓",
            "collected",
            stage(TrafficStage::Deleted),
            "deleted by the recipient: done",
        ),
        row(
            "○",
            "waiting",
            Color::Yellow,
            "not there yet; red after a minute",
        ),
        row("✗", "refused", Color::Red, "refused or expired, and why"),
        Line::raw("The time is from received to delivered."),
        Line::from(vec![
            Span::styled("Control", fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
            Span::raw(" is traffic with the mediator itself, such as"),
        ]),
        Line::raw("checking for mail. It goes no further, so it is counted"),
        Line::raw("apart. C shows it."),
    ]
}

/// Arrivals over the last minute as a strip of bars.
fn strip(cells: &[u64], color: Color) -> Span<'static> {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let max = cells.iter().copied().max().unwrap_or(0).max(1);
    let bars: String = cells
        .iter()
        .map(|n| match n {
            0 => '·',
            n => BARS[(n * 7).div_ceil(max).min(7) as usize],
        })
        .collect();
    Span::styled(bars, fg(color))
}

/// The two rate strips: messages, and the control traffic apart from them.
fn summary(m: &MonitorPane, now: Instant) -> Vec<Line<'static>> {
    let t = &m.tracks;
    let (waiting, failed) = t.waiting_and_failed();
    let mix = t.control_mix(now);
    let count = |n: usize, what: &str, color| {
        let style = if n > 0 { fg(color) } else { dim() };
        Span::styled(format!("  {n} {what}"), style)
    };
    let mut control = vec![
        Span::styled(" control  ", dim()),
        strip(&t.control_strip.cells(now), Color::DarkGray),
        Span::styled(
            format!(
                " {:>4}/min  {} account{}",
                t.control_strip.total(now),
                mix.accounts,
                if mix.accounts == 1 { "" } else { "s" }
            ),
            dim(),
        ),
    ];
    for (kind, n) in mix.kinds.iter().take(3) {
        control.push(Span::styled(format!("  {kind} {n}"), dim()));
    }
    vec![
        Line::from(vec![
            Span::styled(" messages ", bold()),
            strip(&t.message_strip.cells(now), Color::Cyan),
            Span::raw(format!(" {:>4}/min", t.message_strip.total(now))),
            count(waiting, "waiting", Color::Yellow),
            count(failed, "refused", Color::Red),
        ]),
        Line::from(control),
    ]
}

/// Which way a message came in and went out.
fn channels(t: &Track) -> String {
    let name = |s: TrafficStage| {
        t.step(s).map(|s| match s.channel {
            TrafficChannel::Websocket => "ws",
            TrafficChannel::Rest => "rest",
            TrafficChannel::PeerMediator => "peer",
            _ => "·",
        })
    };
    let out = name(TrafficStage::Delivered).or_else(|| name(TrafficStage::Forwarded));
    match (name(TrafficStage::Received), out) {
        (None, None) => String::new(),
        (i, o) => format!("{}→{}", i.unwrap_or("?"), o.unwrap_or("")),
    }
}

fn who(book: &AddressBook, hash: Option<&str>) -> String {
    hash.map_or("·".into(), |h| label(book, h))
}

/// The columns of the message list, for a pane this wide.
struct Columns {
    name: usize,
    status: usize,
    /// Protocol, protection, size, channels and type: full screen only.
    more: bool,
}

impl Columns {
    fn new(width: u16, names: &[String], full: bool) -> Self {
        // gutter, time, arrow, track, gaps
        const FIXED: u16 = 1 + 9 + 4 + 8;
        const MORE: u16 = 8 + 8 + 8 + 11;
        let more = full && width >= FIXED + MORE + 14 * 2 + 16;
        let status = if more { 24 } else { 14 };
        let left = width.saturating_sub(FIXED + status + if more { MORE } else { 0 });
        let widest = fit_width(names, 14, if more { 40 } else { 32 });
        Self {
            name: (left / 2).clamp(10, widest) as usize,
            status: status as usize,
            more,
        }
    }

    fn header(&self) -> Line<'static> {
        let mut text = format!(
            " {:<9}{:<n$}    {:<n$} {:<8}{:<s$}",
            "time",
            "from",
            "to",
            "progress",
            "",
            n = self.name,
            s = self.status
        );
        if self.more {
            text += &format!(
                "{:<8}{:<8}{:<8}{:<11}{}",
                "wire", "crypto", "size", "in→out", "type"
            );
        }
        Line::styled(text, bold())
    }
}

/// How a row stands to the selected one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    None,
    /// The same two accounts.
    Related,
    Selected,
}

fn message_line(t: &Track, s: &State, cols: &Columns, mark: Mark, now: Instant) -> Line<'static> {
    let control = s.monitor.tracks.is_control(t);
    let progress = t.progress();
    // A finished message steps back; one still under way, or failed, stays.
    let settled = progress.is_final() && !progress.is_failure();
    let name = |hash: Option<&str>| {
        let mut style = if control {
            dim()
        } else {
            fg(account_color(hash, s.depth))
        };
        match mark {
            // The names only: over the track it would swap its colours.
            Mark::Selected => style = style.add_modifier(Modifier::REVERSED),
            Mark::Related => style = style.add_modifier(Modifier::BOLD),
            Mark::None if settled => style = style.add_modifier(Modifier::DIM),
            Mark::None => {}
        }
        Span::styled(fit(&who(&s.book, hash), cols.name), style)
    };
    let (says, color) = status(t, now);
    let mut spans = vec![
        match mark {
            Mark::Selected => Span::styled("▌", fg(Color::White)),
            Mark::Related => Span::styled("▏", fg(Color::White)),
            Mark::None => Span::raw(" "),
        },
        Span::styled(
            t.first().map_or(String::new(), |f| time_of(&f.at)) + " ",
            dim(),
        ),
        name(t.from.as_deref()),
        Span::styled(" ─▶ ", dim()),
        name(t.to.as_deref()),
        Span::raw(" "),
    ];
    if control {
        // It ends at the mediator: there is no track to follow.
        let kind = t.message_type.as_deref().map(kind_of).unwrap_or_default();
        spans.push(Span::styled(
            fit(&format!("control {kind}"), 8 + cols.status),
            dim(),
        ));
    } else {
        spans.extend(track_spans(t, now));
        spans.push(Span::raw(" "));
        let says = if cols.more {
            fit(&says, cols.status - 1) + " "
        } else {
            says
        };
        spans.push(Span::styled(says, fg(color)));
    }
    if cols.more {
        let (wire, wire_color) = protocol_tag(t.protocol);
        let (class, class_color) = class_tag(t.envelope, t.pq_kem);
        spans.push(Span::styled(format!("{wire:<8}"), fg(wire_color)));
        spans.push(Span::styled(format!("{class:<8}"), fg(class_color)));
        spans.push(Span::styled(format!("{:<8}", human_bytes(t.size())), dim()));
        spans.push(Span::styled(format!("{:<11}", channels(t)), dim()));
        // Of a message on its way to someone the mediator reads no type; the
        // forward that carried it goes without saying.
        if let Some(kind) = t.message_type.as_deref().filter(|_| !control).map(kind_of)
            && kind != "forward"
        {
            spans.push(Span::styled(kind, dim()));
        }
    }
    Line::from(spans)
}

/// The messages, one a row, the newest at the bottom.
pub(crate) fn render_messages(f: &mut Frame, area: Rect, s: &mut State, now: Instant) {
    let full = s.monitor.full;
    let notice = s.monitor.recent_notice(now);
    let [top, head, body, foot] = Layout::vertical([
        Constraint::Length(2 + u16::from(notice.is_some())),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(area);
    let mut lines = summary(&s.monitor, now);
    lines.extend(notice);
    f.render_widget(Paragraph::new(lines), top);
    f.render_widget(Paragraph::new(legend()), foot);

    let height = body.height as usize;
    let rows = s.monitor.rows();
    s.monitor.page = height;
    if rows.is_empty() {
        f.render_widget(Paragraph::new(guide()).wrap(Wrap { trim: false }), body);
        return;
    }
    let range = s.monitor.window(&rows, height);
    let shown: Vec<&Track> = rows[range.clone()]
        .iter()
        .filter_map(|serial| s.monitor.tracks.get(*serial))
        .collect();
    let names: Vec<String> = shown
        .iter()
        .flat_map(|t| [&t.from, &t.to])
        .map(|h| who(&s.book, h.as_deref()))
        .collect();
    let cols = Columns::new(area.width, &names, full);
    let selected = s.monitor.selected_track();
    let lines: Vec<Line> = rows[range]
        .iter()
        .filter_map(|serial| Some((*serial, s.monitor.tracks.get(*serial)?)))
        .map(|(serial, t)| {
            let mark = if s.monitor.selected == Some(serial) {
                Mark::Selected
            } else if selected.is_some_and(|x| t.between(x.from.as_deref(), x.to.as_deref())) {
                Mark::Related
            } else {
                Mark::None
            };
            message_line(t, s, &cols, mark, now)
        })
        .collect();
    f.render_widget(Paragraph::new(cols.header()), head);
    f.render_widget(Paragraph::new(lines), body);
}

/// One lane of the flow view: heavier with more messages, with the pulse of
/// the latest one at `pulse` (0 to 1 along it).
fn lane(width: usize, messages: usize, color: Color, pulse: Option<f64>) -> Vec<Span<'static>> {
    let bar = match messages {
        0..=2 => "─",
        3..=9 => "━",
        _ => "▬",
    };
    let at = pulse.map(|p| ((p * width as f64) as usize).min(width.saturating_sub(1)));
    (0..width)
        .map(|x| {
            if at == Some(x) {
                Span::styled("●", fg(Color::White).add_modifier(Modifier::BOLD))
            } else if x + 1 == width {
                Span::styled("▶", fg(color))
            } else {
                Span::styled(bar, fg(color))
            }
        })
        .collect()
}

/// How far the pulse of a flow's latest message has run: 0 to 1 from sender
/// to recipient, stopping at the mediator while the message waits there.
fn pulse_of(t: &Track, now: Instant) -> Option<f64> {
    let step = t
        .steps
        .iter()
        .rev()
        .find(|s| s.stage != TrafficStage::Deleted)?;
    let age = now.duration_since(step.seen);
    if age >= PULSE {
        return None;
    }
    let run = age.as_secs_f64() / PULSE.as_secs_f64();
    let through = matches!(
        step.stage,
        TrafficStage::Delivered | TrafficStage::Forwarded
    ) && step.outcome.is_none();
    Some(if through { run } else { run.min(0.5) })
}

fn flow_line(
    flow: &Flow<'_>,
    s: &State,
    name_w: usize,
    lane_w: usize,
    now: Instant,
) -> Line<'static> {
    let name = |hash: Option<&str>| {
        Span::styled(
            fit(&who(&s.book, hash), name_w),
            fg(account_color(hash, s.depth)),
        )
    };
    let pulse = pulse_of(flow.last, now);
    let before = pulse.filter(|p| *p < 0.45).map(|p| p / 0.45);
    let after = pulse.filter(|p| *p > 0.55).map(|p| (p - 0.55) / 0.45);
    let at_mediator = pulse.is_some() && before.is_none() && after.is_none();
    let out = if flow.failed > 0 && flow.last.progress().is_failure() {
        Color::Red
    } else if flow.waiting > 0 {
        Color::Yellow
    } else {
        stage_color(TrafficStage::Delivered)
    };
    let mut spans = vec![Span::raw(" "), name(flow.from), Span::raw(" ")];
    spans.extend(lane(
        lane_w,
        flow.messages,
        stage_color(TrafficStage::Received),
        before,
    ));
    let hub = if at_mediator {
        fg(Color::Black).bg(Color::White)
    } else {
        fg(Color::White).bg(Color::Blue)
    };
    spans.push(Span::styled(" ◉ ", hub));
    spans.extend(lane(lane_w, flow.messages, out, after));
    spans.push(Span::raw(" "));
    spans.push(name(flow.to));
    spans.push(Span::styled(format!(" {:>5}", flow.messages), bold()));
    if flow.waiting > 0 {
        spans.push(Span::styled(
            format!("  {} waiting", flow.waiting),
            fg(Color::Yellow),
        ));
    }
    if flow.failed > 0 {
        spans.push(Span::styled(
            format!("  {} refused", flow.failed),
            fg(Color::Red),
        ));
    }
    Line::from(spans)
}

/// Who is sending to whom, through the mediator.
pub(crate) fn render_flow(f: &mut Frame, area: Rect, s: &mut State, now: Instant) {
    let [top, head, body, foot] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(area);
    f.render_widget(Paragraph::new(summary(&s.monitor, now)), top);
    let flows = s.monitor.tracks.flows();
    if flows.is_empty() {
        f.render_widget(
            Paragraph::new(Line::styled(" no messages between accounts yet", dim())),
            body,
        );
        return;
    }
    let shown = &flows[..flows.len().min(body.height as usize)];
    let names: Vec<String> = shown
        .iter()
        .flat_map(|x| [x.from, x.to])
        .map(|h| who(&s.book, h))
        .collect();
    // margins, hub, count and its notes
    const FIXED: u16 = 3 + 3 + 6 + 11;
    let free = area.width.saturating_sub(FIXED);
    let name_w = fit_width(&names, 10, 40).min((free / 3).max(8));
    let lane_w = (free.saturating_sub(2 * name_w) / 2).clamp(3, 40) as usize;
    let name_w = name_w as usize;
    let lines: Vec<Line> = shown
        .iter()
        .map(|x| flow_line(x, s, name_w, lane_w, now))
        .collect();
    let hub_at = 2 + name_w + lane_w;
    let title = format!(
        " {:<w$}{:<gap$}{}",
        "from",
        "mediator",
        "to",
        w = hub_at.saturating_sub(3),
        gap = lane_w + 6
    );
    f.render_widget(Paragraph::new(Line::styled(title, bold())), head);
    f.render_widget(Paragraph::new(lines), body);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" ─▶ ", fg(stage_color(TrafficStage::Received))),
            Span::raw("sent in  "),
            Span::styled("─▶ ", fg(stage_color(TrafficStage::Delivered))),
            Span::raw("delivered  "),
            Span::styled("─▶ ", fg(Color::Yellow)),
            Span::raw("some waiting  "),
            Span::styled("─▶ ", fg(Color::Red)),
            Span::raw("refused  "),
            Span::styled("─ ━ ▬ heavier: more messages", dim()),
        ])),
        foot,
    );
}

/// What a step means for the message, in words.
fn explain(stage: TrafficStage) -> &'static str {
    match stage {
        TrafficStage::Received => "taken in from the sender",
        TrafficStage::Stored => "queued for the recipient",
        TrafficStage::Delivered => "handed to the recipient",
        TrafficStage::Forwarded => "sent on to the next mediator",
        TrafficStage::Deleted => "deleted from the queue",
        TrafficStage::Refused => "the mediator refused it",
        TrafficStage::Expired => "never collected in time",
        TrafficStage::Purged => "the queue was emptied",
        _ => "",
    }
}

/// The selected message: who, what, and each step with its time.
fn detail(t: &Track, s: &State, now: Instant) -> Vec<Line<'static>> {
    let field = |name: &'static str, value: String, style: Style| {
        Line::from(vec![
            Span::styled(format!(" {name:<9}"), dim()),
            Span::styled(value, style),
        ])
    };
    let party = |name, hash: Option<&str>| {
        let shown = who(&s.book, hash);
        let hash_text = hash.map(short).filter(|h| *h != shown);
        let mut line = field(name, shown, fg(account_color(hash, s.depth)));
        if let Some(h) = hash_text {
            line.push_span(Span::styled(format!("  {h}"), dim()));
        }
        line
    };
    let (says, color) = status(t, now);
    let (wire, wire_color) = protocol_tag(t.protocol);
    let (class, class_color) = class_tag(t.envelope, t.pq_kem);
    let class = if class.is_empty() { "unknown" } else { class };
    let mut lines = vec![
        party("from", t.from.as_deref()),
        party("to", t.to.as_deref()),
        field("status", says, fg(color).add_modifier(Modifier::BOLD)),
        field("wire", wire.into(), fg(wire_color)),
        field("crypto", class.into(), fg(class_color)),
        field("size", human_bytes(t.size()), Style::default()),
    ];
    if let Some(kind) = &t.message_type {
        lines.push(field("type", kind.clone(), Style::default()));
    }
    if let Some(id) = &t.id {
        lines.push(field("id", short(id), Style::default()));
    }
    lines.push(Line::raw(""));
    let first = t.first().map(|f| f.at.system_time());
    for step in &t.steps {
        let color = if step.outcome.is_some() {
            Color::Red
        } else {
            stage_color(step.stage)
        };
        let since = first
            .and_then(|first| step.at.system_time().duration_since(first).ok())
            .unwrap_or_default();
        lines.push(Line::from(vec![
            Span::styled(" ● ", fg(color)),
            Span::styled(format!("{:<10}", step.stage.to_string()), fg(color)),
            Span::raw(time_ms(&step.at)),
            Span::styled(format!("  +{}", span_of(since)), dim()),
        ]));
        lines.push(Line::from(vec![
            Span::styled(" ┃ ", fg(color)),
            Span::styled(format!("{}, {}", explain(step.stage), step.channel), dim()),
        ]));
        if let Some((code, detail)) = &step.outcome {
            lines.push(Line::styled(format!(" ┃ {code}"), fg(Color::Red)));
            if let Some(d) = detail {
                lines.push(Line::styled(format!(" ┃ {d}"), fg(Color::Red)));
            }
        }
    }
    let (n, waiting) = s
        .monitor
        .tracks
        .list(false)
        .filter(|(_, x)| x.between(t.from.as_deref(), t.to.as_deref()))
        .fold((0, 0), |(n, w), (_, x)| {
            (n + 1, w + usize::from(x.progress() == Progress::Waiting))
        });
    if n > 0 {
        lines.push(Line::raw(""));
        lines.push(Line::raw(format!(
            " {n} message(s) between these two, {waiting} waiting"
        )));
        lines.push(Line::styled(
            if s.monitor.only_pair.is_some() {
                " ⏎ shows everyone's again"
            } else {
                " ⏎ shows only theirs"
            },
            dim(),
        ));
    }
    lines
}

/// Beside the full-screen message list: the selected message, and how to read
/// the list.
pub(crate) fn render_side(f: &mut Frame, area: Rect, s: &State, now: Instant) {
    let guide = guide();
    let selected = s.monitor.selected_track();
    let guide_height = guide.len() as u16 + 1;
    let block = |title| {
        Block::default()
            .borders(Borders::LEFT)
            .border_style(dim())
            .title(title)
    };
    let mut top = area;
    // The selected message needs the room more when there is not enough.
    if selected.is_none() || area.height >= guide_height + 22 {
        let [above, below] =
            Layout::vertical([Constraint::Min(0), Constraint::Length(guide_height)]).areas(area);
        f.render_widget(Paragraph::new(guide).block(block("")), below);
        top = above;
    }
    let lines = match selected {
        Some(t) => detail(t, s, now),
        None => vec![Line::styled(" ↑ selects a message to follow", dim())],
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block(" Message ")),
        top,
    );
}

#[cfg(test)]
mod tests {
    use super::super::Tab;
    use super::super::monitor::View;
    use super::super::screens::testing::{draw, draw_buffer, state};
    use super::super::tracks::testing::step;
    use super::*;
    use serde_json::json;

    /// A monitor holding one finished message, one waiting, one refused and
    /// some control traffic.
    fn watching() -> State {
        let mut s = state(Tab::Queues);
        s.depth = ColorDepth::Indexed256;
        s.monitor.visible = true;
        s.monitor.running = true;
        for (did, name) in [
            ("did:example:alice", "Alice"),
            ("did:example:bob", "Bob"),
            ("did:example:registry", "Trust Registry"),
        ] {
            s.book.insert(did, name);
        }
        let id = |did: &str| sha256::digest(did);
        let (alice, bob) = (id("did:example:alice"), id("did:example:bob"));
        let (registry, mediator) = (id("did:example:registry"), id("did:example:mediator"));
        let at = |ms: u32| json!({ "occurredAt": format!("2026-12-22T05:30:00.{ms:03}Z") });
        let mut arrival = at(0);
        arrival["envelope"] = json!("pqHybrid");
        arrival["pqKem"] = json!("mlkem1024");
        arrival["messageType"] = json!("https://didcomm.org/routing/2.0/forward");
        let refused = json!({ "outcome": { "code": "limits.queue.full" } });
        let pickup = json!({
            "messageType": "https://didcomm.org/messagepickup/3.0/status-request",
        });
        let now = Instant::now();
        for e in [
            step("received", "m1", &alice, &mediator, arrival),
            step("stored", "m1", &alice, &bob, at(4)),
            step("delivered", "m1", &alice, &bob, at(12)),
            step("deleted", "m1", &alice, &bob, at(30)),
            step("received", "c1", &bob, &mediator, pickup),
            step(
                "received",
                "m2",
                &bob,
                &registry,
                json!({ "protocol": "tsp" }),
            ),
            step(
                "stored",
                "m2",
                &bob,
                &registry,
                json!({ "protocol": "tsp" }),
            ),
            step("received", "m3", &alice, &registry, json!({})),
            step("refused", "m3", &alice, &registry, refused),
            step("stored", "m4", &bob, &alice, json!({})),
        ] {
            s.monitor.tracks.record(&e, now);
        }
        s
    }

    fn line<'a>(shown: &'a str, what: &str) -> &'a str {
        shown
            .lines()
            .find(|l| l.contains(what))
            .unwrap_or_else(|| panic!("no line with {what:?} in:\n{shown}"))
    }

    #[test]
    fn each_message_is_one_row_whose_track_says_how_far_it_got() {
        let mut s = watching();
        let shown = draw(&mut s, 200, 40);
        assert!(
            line(&shown, "collected 12ms").contains("●━●━●━✓"),
            "{shown}"
        );
        assert!(line(&shown, "waiting 0s").contains("●━●┄○┄○"), "{shown}");
        assert!(line(&shown, "limits.queue").contains("●━✗"), "{shown}");
        // m4 was stored before the monitor saw it arrive.
        assert!(shown.contains("○━●┄○┄○"), "{shown}");
        assert!(line(&shown, "4/min").contains("2 waiting"), "{shown}");
        assert!(
            line(&shown, " control ").contains("status-request 1"),
            "{shown}"
        );
        assert!(
            line(&shown, "● received").contains("✓ collected"),
            "the legend"
        );
        assert!(shown.contains("4 messages"), "{shown}");
        assert_eq!(shown.matches("control status-request").count(), 0);

        s.monitor.show_control = true;
        let shown = draw(&mut s, 200, 40);
        assert!(shown.contains("control status-request"), "{shown}");
    }

    #[test]
    fn full_screen_shows_more_and_the_selected_message_in_detail() {
        let mut s = watching();
        s.monitor.full = true;
        let shown = draw(&mut s, 200, 50);
        assert!(
            line(&shown, "collected 12ms").contains("PQ-1024"),
            "{shown}"
        );
        assert!(shown.contains("How to read a message"), "{shown}");
        assert!(!shown.contains("by depth"), "the screen behind is covered");

        s.monitor.move_back(i64::MAX);
        let shown = draw(&mut s, 200, 50);
        for part in [
            "taken in from the sender",
            "+12ms",
            "2 message(s) between these two, 1 waiting",
            "⏸ 3 newer",
        ] {
            assert!(shown.contains(part), "{part}:\n{shown}");
        }
        s.monitor.toggle_pair();
        let shown = draw(&mut s, 200, 50);
        assert!(shown.contains("one conversation"), "{shown}");
        assert!(!shown.contains("limits.queue"), "{shown}");
    }

    #[test]
    fn selecting_a_message_leaves_its_tracks_colours_alone() {
        let mut s = watching();
        s.monitor.full = true;
        s.monitor.move_back(i64::MAX);
        let shown = draw(&mut s, 200, 50);
        let buffer = draw_buffer(&mut s, 200, 50);
        let y = shown.lines().position(|l| l.contains("●━●━●━✓")).unwrap() as u16;
        let row = shown.lines().nth(y as usize).unwrap();
        let x = row.chars().position(|c| c == '●').unwrap() as u16;
        let color = |dx: u16| buffer[(x + dx, y)].fg;
        assert_eq!(
            [color(0), color(2), color(4), color(6)],
            [Color::Cyan, Color::Blue, Color::Green, Color::Magenta]
        );
        for dx in 0..7 {
            assert!(!buffer[(x + dx, y)].modifier.contains(Modifier::REVERSED));
        }
        let name = row.chars().collect::<Vec<_>>();
        let at = name
            .windows(5)
            .position(|w| w.iter().collect::<String>() == "Alice");
        assert!(
            buffer[(at.unwrap() as u16, y)]
                .modifier
                .contains(Modifier::REVERSED)
        );
    }

    #[test]
    fn new_traffic_does_not_move_what_is_being_read() {
        let mut s = watching();
        s.monitor.move_back(1);
        let selected = s.monitor.selected;
        for i in 0..100 {
            let e = step("stored", &format!("n{i}"), "x", "y", json!({}));
            s.monitor.tracks.record(&e, Instant::now());
        }
        let rows = s.monitor.rows();
        s.monitor.window(&rows, 3);
        assert_eq!(s.monitor.selected, selected);
        // Back past the newest follows again.
        s.monitor.move_back(-1_000);
        assert_eq!(s.monitor.selected, None);
        assert_eq!(s.monitor.window(&rows, 3), rows.len() - 3..rows.len());
        // Going up a row at a time scrolls only at the top edge.
        s.monitor.move_back(1);
        assert_eq!(s.monitor.window(&rows, 3), rows.len() - 3..rows.len());
        s.monitor.move_back(3);
        assert_eq!(s.monitor.window(&rows, 3), rows.len() - 4..rows.len() - 1);
        s.monitor.move_back(i64::MAX);
        assert_eq!(s.monitor.window(&rows, 3), 0..3);
    }

    #[test]
    fn the_flow_view_draws_who_sends_to_whom() {
        let mut s = watching();
        s.monitor.full = true;
        s.monitor.set_view(View::Flow);
        let now = Instant::now();
        assert!(s.monitor.moving(now), "a message just passed");
        assert!(!s.monitor.moving(now + PULSE), "and then it rests");
        let shown = draw(&mut s, 160, 30);
        let row = shown
            .lines()
            .find(|l| l.contains("Bob") && l.contains("Trust Registry"))
            .expect("a flow");
        assert!(row.contains("◉") && row.contains("1 waiting"), "{shown}");
    }

    #[test]
    fn it_fits_a_small_terminal() {
        for full in [false, true] {
            for view in [View::Messages, View::Steps, View::Flow, View::Totals] {
                for (w, h) in [(40, 10), (80, 24), (20, 6)] {
                    let mut s = watching();
                    s.monitor.full = full;
                    s.monitor.set_view(view);
                    s.monitor.move_back(2);
                    draw(&mut s, w, h);
                }
            }
        }
    }

    #[test]
    fn an_empty_monitor_explains_itself() {
        let mut s = state(Tab::Queues);
        s.monitor.visible = true;
        let shown = draw(&mut s, 200, 40);
        assert!(shown.contains("How to read a message"), "{shown}");
    }
}
