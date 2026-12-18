//! Post-quantum readiness: the mediator's DID and release, this console's own
//! DID, and every DID in the address book — what each publishes for hybrid
//! ML-KEM DIDComm, and what a message between them gets.
//!
//! Read from DID documents only. The mediator knows accounts by hash, never
//! by DID, so an account is checked only when the address book gives its
//! DID; entries that give a bare hash are counted, not checked.

use affinidi_messaging_mediator_admin::pqc::{
    CryptoPosture, DidPqc, KemSet, MediatorIssue, MediatorPqc, MediatorRelease, Readiness,
    hybrid_between,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, Wrap};

use super::super::format::{fit_width, short_did};
use super::super::state::{PqcReport, PqcRow, State};
use super::{header_style, loaded_ago, selected_style};

const OK: Color = Color::Green;
const WARN: Color = Color::Yellow;
const BAD: Color = Color::Red;
const DIM: Color = Color::DarkGray;

pub(super) fn render(f: &mut Frame, area: Rect, s: &mut State) {
    let Some(report) = s.pqc.clone() else {
        f.render_widget(
            Paragraph::new("Resolving the mediator's and the address book's DIDs…")
                .block(Block::bordered().title(" Post-quantum readiness ")),
            area,
        );
        return;
    };
    let top = summary_lines(&report);
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(top.len() as u16 + 2),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .split(area);
    f.render_widget(
        Paragraph::new(top)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(format!(
                " Post-quantum readiness — as DID documents advertise it, not observed traffic{} ",
                loaded_ago(s.pqc_loaded)
            ))),
        parts[0],
    );
    known_table(f, parts[1], s, &report);

    let advice = s
        .pqc_table
        .selected()
        .and_then(|i| report.known.get(i))
        .map(row_advice)
        .unwrap_or_default();
    f.render_widget(
        Paragraph::new(Line::styled(advice, Style::default().fg(DIM))),
        parts[2],
    );
}

/// The mediator's TSP posture: what its DID declares, as capped by what it
/// publishes, and the two keys a hybrid peer's TSP uses.
fn tsp_line(d: &DidPqc) -> Line<'static> {
    let (label, colour) = match d.posture {
        Some(p @ (CryptoPosture::Hybrid | CryptoPosture::Pq)) => (p.as_str().to_string(), OK),
        Some(p) => (p.as_str().to_string(), DIM),
        None => ("unknown".to_string(), WARN),
    };
    let mut spans = vec![
        Span::raw("  TSP      posture "),
        Span::styled(format!("{label}  "), Style::default().fg(colour)),
    ];
    spans.extend(check("MLKEM768-X25519", d.tsp_hybrid_key));
    spans.extend(check("ML-DSA-65 signing", d.tsp_ml_dsa_65));
    Line::from(spans)
}

/// The mediator and this console's own DID.
fn summary_lines(r: &PqcReport) -> Vec<Line<'static>> {
    let mut out = Vec::new();
    match &r.mediator {
        Ok(m) => mediator_lines(m, &mut out),
        Err(e) => out.push(Line::styled(
            format!("mediator  could not read its DID document: {e}"),
            Style::default().fg(BAD),
        )),
    }
    out.push(Line::raw(""));
    match &r.me {
        Ok(me) => {
            let readiness = me.readiness();
            let mut line = vec![
                Span::raw(format!("you       {}  ", short_did(&me.did))),
                verdict_span(readiness),
            ];
            if let Ok(m) = &r.mediator {
                let to = hybrid_between(me, &m.did);
                line.push(Span::raw("   you → mediator: "));
                line.push(match to.authcrypt {
                    Some(set) => Span::styled(format!("hybrid {set}"), Style::default().fg(OK)),
                    None => Span::styled("classical", Style::default().fg(WARN)),
                });
            }
            out.push(Line::from(line));
            if let Some(advice) = readiness.advice() {
                out.push(Line::styled(
                    format!("          → {advice}"),
                    Style::default().fg(DIM),
                ));
            }
        }
        Err(e) => out.push(Line::styled(
            format!("you       could not read your DID document: {e}"),
            Style::default().fg(BAD),
        )),
    }
    out
}

fn mediator_lines(m: &MediatorPqc, out: &mut Vec<Line<'static>>) {
    let d = &m.did;
    out.push(Line::from(vec![
        Span::styled("mediator  ", Style::default().add_modifier(Modifier::BOLD)),
        Span::raw(format!("{}  (did:{})  ", short_did(&d.did), d.method())),
        verdict_span(d.readiness()),
    ]));

    let mut keys = vec![Span::raw("  DID      ")];
    keys.extend(check("ML-KEM-1024", d.ml_kem_1024.is_some()));
    keys.extend(check("ML-KEM-768", d.ml_kem_768.is_some()));
    keys.extend(check("X25519 pair", d.classical_key_agreement));
    keys.extend(check("accepts pq-hybrid", d.accepts_hybrid));
    keys.extend(check(&ml_dsa_label(d), !d.ml_dsa.is_empty()));
    out.push(Line::from(keys));
    out.push(tsp_line(d));

    let mut release = vec![Span::raw("  release (as reported)  ")];
    match m.release {
        Some(MediatorRelease {
            hybrid_768,
            rest_inbound,
            ml_kem_1024,
        }) => {
            release.extend(check("hybrid ML-KEM-768 (≥0.61)", hybrid_768));
            release.extend(check("REST /inbound (≥0.63)", rest_inbound));
            release.extend(check("ML-KEM-1024 (≥0.64)", ml_kem_1024));
        }
        None => release.push(Span::styled(
            "version unknown: can't tell what it opens",
            Style::default().fg(WARN),
        )),
    }
    out.push(Line::from(release));

    let issues = m.issues();
    if issues.is_empty() {
        let strength = match d.readiness() {
            Readiness::Ready(KemSet::MlKem1024) => {
                "opted-in senders reach it with ML-KEM-1024 hybrid envelopes (CNSA 2.0)"
            }
            _ => "opted-in senders reach it with hybrid envelopes",
        };
        out.push(Line::styled(
            format!("  ✓ {strength}"),
            Style::default().fg(OK),
        ));
    }
    for issue in issues {
        let (text, color) = match issue {
            MediatorIssue::UndecodableKey(kid) => (
                format!("✗ its DID publishes key {kid}, which does not decode: check the document"),
                BAD,
            ),
            MediatorIssue::ReleaseTooOld(set) => (
                format!("✗ its DID advertises {set} but this release can't open it: upgrade the mediator"),
                BAD,
            ),
            MediatorIssue::RestInboundRefuses => (
                "⚠ this release refuses hybrid envelopes on REST /inbound (WebSocket is fine): upgrade to 0.63+".into(),
                WARN,
            ),
            MediatorIssue::NotAdvertised(r) => (
                format!(
                    "⚠ not opted in — {}",
                    r.advice().unwrap_or("its DID publishes no ML-KEM key")
                ),
                WARN,
            ),
        };
        out.push(Line::styled(
            format!("  {text}"),
            Style::default().fg(color),
        ));
    }
    out.push(Line::styled(
        "  build: not reported — published builds include `post-quantum` (on by default)",
        Style::default().fg(DIM),
    ));
}

fn known_table(f: &mut Frame, area: Rect, s: &mut State, r: &PqcReport) {
    let mediator = r.mediator.as_ref().ok().map(|m| &m.did);
    let names: Vec<String> = r.known.iter().map(|k| k.name.clone()).collect();
    let rows: Vec<Row> = r
        .known
        .iter()
        .map(|k| match &k.pqc {
            Ok(p) => {
                let readiness = p.readiness();
                let kem = match (&p.ml_kem_1024, &p.ml_kem_768) {
                    (Some(_), Some(_)) => "1024 + 768",
                    (Some(_), None) => "1024",
                    (None, Some(_)) => "768",
                    (None, None) => "–",
                };
                let (route, color) = route(mediator, p);
                Row::new(vec![
                    Cell::from(k.name.clone()),
                    Cell::from(short_did(&k.did)),
                    Cell::from(p.method().to_string()),
                    Cell::from(kem),
                    Cell::from(if p.accepts_hybrid { "yes" } else { "–" }),
                    Cell::from(if p.ml_dsa.is_empty() {
                        "–".to_string()
                    } else {
                        ml_dsa_label(p)
                    }),
                    Cell::from(readiness.label()).style(Style::default().fg(color_of(readiness))),
                    Cell::from(route).style(Style::default().fg(color)),
                ])
            }
            Err(e) => Row::new(vec![
                Cell::from(k.name.clone()),
                Cell::from(short_did(&k.did)),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
                Cell::from(format!("unresolved: {e}")).style(Style::default().fg(BAD)),
                Cell::from(""),
            ]),
        })
        .collect();

    let checked = r.known.iter().filter(|k| k.pqc.is_ok()).count();
    let ready = r
        .known
        .iter()
        .filter(|k| k.pqc.as_ref().is_ok_and(|p| p.readiness().is_ready()))
        .count();
    let mut title = format!(" Address book — {ready} of {checked} DIDs opted in");
    if let Some(share) = (ready * 100).checked_div(checked) {
        title.push_str(&format!(" ({share}%)"));
    }
    let unresolved = r.known.len() - checked;
    if unresolved > 0 {
        title.push_str(&format!(", {unresolved} unresolved"));
    }
    if r.bare > 0 {
        title.push_str(&format!(", {} bare hashes not checked", r.bare));
    }
    if r.over_cap > 0 {
        title.push_str(&format!(
            ", {} more not checked (limit {})",
            r.over_cap,
            affinidi_messaging_mediator_admin::PQC_SURVEY_MAX
        ));
    }
    title.push(' ');
    if r.known.is_empty() {
        f.render_widget(
            Paragraph::new(
                "No DIDs in the address book. Name an account with n (giving its DID) \
                 to check it here: the mediator knows accounts only by hash.",
            )
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title(title)),
            area,
        );
        return;
    }
    let table = Table::new(
        rows,
        [
            Constraint::Length(fit_width(&names, 10, 28)),
            Constraint::Length(32),
            Constraint::Length(7),
            Constraint::Length(11),
            Constraint::Length(8),
            Constraint::Length(10),
            // Wide enough for the longest verdict ("classical (method can't
            // opt in)"), which was cut off at 24.
            Constraint::Length(status_width(&r.known)),
            Constraint::Fill(1),
        ],
    )
    .header(
        Row::new(vec![
            "name",
            "DID",
            "method",
            "ML-KEM",
            "accepts",
            "ML-DSA",
            "status",
            "via mediator",
        ])
        .style(header_style()),
    )
    .row_highlight_style(selected_style())
    .block(Block::default().borders(Borders::ALL).title(title));
    f.render_stateful_widget(table, area, &mut s.pqc_table);
}

/// The status column's width: its longest verdict, from 10 to 32.
fn status_width(known: &[PqcRow]) -> u16 {
    let labels: Vec<String> = known
        .iter()
        .map(|k| match &k.pqc {
            Ok(p) => p.readiness().label().to_string(),
            Err(_) => String::new(),
        })
        .collect();
    fit_width(&labels, 10, 32)
}

/// A message to `p` through the mediator is two encryption layers: the
/// forward to the mediator (hybrid when the mediator opts in) and the
/// message inside it (hybrid when `p` opts in).
fn route(mediator: Option<&DidPqc>, p: &DidPqc) -> (String, Color) {
    let inner = p.readiness().is_ready();
    let outer = mediator.is_some_and(|m| m.readiness().is_ready());
    match (outer, inner) {
        (true, true) => ("hybrid, both layers".into(), OK),
        (false, true) => ("inner only (mediator classical)".into(), WARN),
        (true, false) => ("outer hop only".into(), WARN),
        (false, false) => ("classical".into(), DIM),
    }
}

fn row_advice(k: &PqcRow) -> String {
    match &k.pqc {
        Ok(p) => match p.readiness().advice() {
            Some(a) => format!(" {}: {a}", k.name),
            None => format!(" {}: opted in with ML-KEM-1024 — nothing to do", k.name),
        },
        Err(_) => format!(" {}: its DID did not resolve; r tries again", k.name),
    }
}

fn ml_dsa_label(p: &DidPqc) -> String {
    match p.ml_dsa.first() {
        Some((_, set)) => set.to_string(),
        None => "ML-DSA signing".into(),
    }
}

fn check(what: &str, ok: bool) -> [Span<'static>; 2] {
    if ok {
        [
            Span::styled("✓ ", Style::default().fg(OK)),
            Span::raw(format!("{what}   ")),
        ]
    } else {
        [
            Span::styled("✗ ", Style::default().fg(DIM)),
            Span::styled(format!("{what}   "), Style::default().fg(DIM)),
        ]
    }
}

fn color_of(r: Readiness) -> Color {
    match r {
        Readiness::Ready(KemSet::MlKem1024) => OK,
        Readiness::Ready(_) => Color::LightGreen,
        Readiness::KeyWithoutProfile | Readiness::ProfileWithoutKey | Readiness::NoClassicalKey => {
            WARN
        }
        Readiness::Classical | Readiness::CannotCarry => DIM,
    }
}

fn verdict_span(r: Readiness) -> Span<'static> {
    let text = if r.is_ready() {
        format!("● {}", r.label())
    } else {
        format!("○ {}", r.label())
    };
    Span::styled(
        text,
        Style::default()
            .fg(color_of(r))
            .add_modifier(Modifier::BOLD),
    )
}

#[cfg(test)]
mod tests {
    use super::super::super::Tab;
    use super::super::testing::{draw, state};
    use super::*;

    fn did(name: &str, kem1024: bool, profile: bool) -> DidPqc {
        DidPqc {
            did: format!("did:webvh:Qm:{name}.example"),
            ml_kem_1024: kem1024.then(|| "#key-7".into()),
            ml_kem_768: None,
            accepts_hybrid: profile,
            classical_key_agreement: true,
            ml_dsa: vec![],
            ..Default::default()
        }
    }

    #[test]
    fn the_tsp_line_shows_the_posture_and_keys() {
        let mut d = did("mediator", true, true);
        d.posture = Some(CryptoPosture::Hybrid);
        d.tsp_hybrid_key = true;
        d.tsp_ml_dsa_65 = true;
        let text: String = tsp_line(&d)
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(text.contains("posture hybrid"), "{text}");
        assert!(text.contains("✓ MLKEM768-X25519"), "{text}");
        assert!(text.contains("✓ ML-DSA-65 signing"), "{text}");
        let classical: String = tsp_line(&did("mediator", false, false))
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect();
        assert!(classical.contains("posture unknown"), "{classical}");
        assert!(classical.contains("✗ MLKEM768-X25519"), "{classical}");
    }

    fn report(mediator_ready: bool) -> PqcReport {
        PqcReport {
            mediator: Ok(MediatorPqc {
                did: did("mediator", mediator_ready, mediator_ready),
                release: MediatorRelease::of("0.64.0"),
            }),
            me: Ok(did("me", false, false)),
            known: vec![
                PqcRow {
                    name: "alice".into(),
                    did: "did:webvh:Qm:alice.example".into(),
                    pqc: Ok(did("alice", true, true)),
                },
                PqcRow {
                    name: "bob".into(),
                    did: "did:webvh:Qm:bob.example".into(),
                    pqc: Ok(did("bob", true, false)),
                },
                PqcRow {
                    name: "carol".into(),
                    did: "did:web:carol.example".into(),
                    pqc: Err("not found".into()),
                },
            ],
            bare: 2,
            over_cap: 3,
        }
    }

    #[test]
    fn the_mediator_the_console_and_the_address_book_are_assessed() {
        let mut s = state(Tab::Pqc);
        s.pqc = Some(report(true));
        let shown = draw(&mut s, 170, 30);
        assert!(shown.contains("ready (ML-KEM-1024)"), "{shown}");
        assert!(shown.contains("CNSA 2.0"), "{shown}");
        assert!(shown.contains("you → mediator: classical"), "{shown}");
        assert!(shown.contains("1 of 2 DIDs opted in (50%)"), "{shown}");
        assert!(shown.contains("1 unresolved"), "{shown}");
        assert!(shown.contains("2 bare hashes not checked"), "{shown}");
        assert!(shown.contains("3 more not checked (limit 500)"), "{shown}");
        assert!(shown.contains("not observed traffic"), "{shown}");
        assert!(shown.contains("key, no accept profile"), "{shown}");
        assert!(shown.contains("hybrid, both layers"), "{shown}");
        assert!(shown.contains("unresolved: not found"), "{shown}");
    }

    #[test]
    fn a_classical_mediator_says_what_to_do() {
        let mut s = state(Tab::Pqc);
        s.pqc = Some(report(false));
        let shown = draw(&mut s, 170, 30);
        assert!(shown.contains("not opted in"), "{shown}");
        assert!(shown.contains("inner only (mediator classical)"), "{shown}");
    }
}
