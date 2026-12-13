//! Target: `trust_task_verify.rs`'s freshness/retention date arithmetic —
//! `freshness_for`, `retention_end`, `claim`, and the `trust-tasks-rs` public
//! API they wrap (`FreshnessPolicy::{default,consequential,record_expiry}`,
//! `TrustTask::{validate_freshness,validate_basic}`,
//! `DEFAULT_MAX_AGE`/`DEFAULT_EXPIRY_HORIZON`/`DEFAULT_SKEW`).
//!
//! An inbound document's attacker-controlled `issuedAt`/`expiresAt`
//! timestamps flow into `SystemTime` arithmetic (`trust-tasks-rs` 0.46 reads
//! each `Rfc3339Timestamp` as an instant through `system_time()`) — the same shape as an
//! earlier WebSocket session-expiry integer-underflow bug. Reachable, authenticated-remote, via
//! `crate::messages::protocols::trust_tasks::process` -> `::consume` ->
//! `trust_task_verify::accept` -> `::check` (freshness) -> `::claim`
//! (`retention_end`) for any served task other than `ping`; `validate_basic`
//! (expiresAt-vs-now, pre-existing, unrelated to this diff) runs later, per
//! task, inside each handler after `accept()` has already returned `Ok`.
//!
//! `freshness_for`/`retention_end`/`claim`/`check`/`accept` in the mediator
//! crate are `pub(crate)` or module-private, so they are never called
//! directly. Instead this harness calls the `pub` `trust-tasks-rs` functions
//! they wrap, with the same policy construction `freshness_for` uses in
//! `trust_task_verify.rs` (keep the two in step if that file changes):
//!
//! ```ignore
//! fn freshness_for(policy: SpecPolicy) -> FreshnessPolicy {
//!     if is_consequential(policy) { FreshnessPolicy::consequential() }
//!     else { FreshnessPolicy::default() }
//! }
//! fn retention_end(doc, policy, now) -> Option<SystemTime> {
//!     freshness_for(policy).record_expiry(doc, now).or_else(|| {
//!         doc.issued_at.as_ref().map_or(now, |at| at.system_time())
//!             .checked_add(DEFAULT_MAX_AGE)?.checked_add(freshness.skew)
//!     })
//! }
//! ```
//!
//! Technique: proptest (property-based, boundary-value-injected timestamps)
//! over the real `TrustTask<Value>` document type and the real
//! `FreshnessPolicy`/`validate_freshness`/`record_expiry` API, plus
//! deterministic boundary-matrix and minimal-repro tests. Oracles:
//!   Tier 1 — no panic, on the realistic (guard-first) call order, for any
//!     `issued_at` a real wall clock could ever present as "not future-dated".
//!   Tier 2 — positive invariants on any `Ok` verdict (`expiresAt > issuedAt`,
//!     `issuedAt <= now + skew`).
//!   Tier 5 — differential: `record_expiry`'s three documented branches
//!     (expiry-within-horizon, expiry-clamped-to-horizon,
//!     no-expiry/max-age fallback) reproduced independently with checked
//!     arithmetic and compared against the live call. Outside the guarded
//!     order the live call could overflow near the end of the representable
//!     range; that is tolerated only where the checked reference also has no
//!     representable answer.
//!
//! Part 3 pins the two structural facts that keep `retention_end`'s
//! fallback formula out of reach in production.
//!
//! A document's timestamps are RFC 3339 text with a four-digit year, so the
//! extremes an attacker can send are `0000-01-01T00:00:00Z` and
//! `9999-12-31T23:59:59Z`; `SystemTime` holds both on every target the
//! mediator runs on.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_time::Rfc3339Timestamp;
use proptest::prelude::*;
use serde_json::json;
use trust_tasks_rs::{
    DEFAULT_EXPIRY_HORIZON, DEFAULT_MAX_AGE, DEFAULT_SKEW, FreshnessPolicy, TrustTask, TypeUri,
};

/// The representable range of an RFC 3339 `date-time` (four-digit year), as
/// Unix seconds: `0000-01-01T00:00:00Z` and `9999-12-31T23:59:59Z`.
const MIN_TS: i64 = -62_167_219_200;
const MAX_TS: i64 = 253_402_300_799;

fn at(secs: i64) -> SystemTime {
    affinidi_time::from_unix_seconds(secs).expect("in SystemTime's range")
}

fn secs(t: SystemTime) -> i64 {
    affinidi_time::unix_seconds(t)
}

/// Build a `TrustTask<Value>` the same shape `trust_tasks::consume` hands to
/// `trust_task_verify::accept` after `serde_json::from_value`: the same pub
/// fields, here `Option<Rfc3339Timestamp>`. A time the format cannot write
/// (outside the four-digit years) cannot arrive in a document, so it is
/// dropped to `None` — the caller filters those cases out first.
fn doc(
    issued_at: Option<SystemTime>,
    expires_at: Option<SystemTime>,
) -> TrustTask<serde_json::Value> {
    let mut d = TrustTask::new(
        "urn:uuid:00000000-0000-4000-8000-000000000000",
        TypeUri::canonical("messaging/account/update", 0, 1).expect("canonical type uri"),
        json!({"did": "did:example:abc", "accountType": "standard"}),
    );
    d.issued_at = issued_at.map(stamp);
    d.expires_at = expires_at.map(stamp);
    d
}

fn stamp(t: SystemTime) -> Rfc3339Timestamp {
    Rfc3339Timestamp::from_system_time(t).expect("a four-digit-year instant")
}

/// The two policies `freshness_for` ever produces — verbatim constructors,
/// not reimplementations.
fn consequential() -> FreshnessPolicy {
    FreshnessPolicy::consequential()
}
fn default_policy() -> FreshnessPolicy {
    FreshnessPolicy::default()
}

/// The clock, to whole seconds (as the mediator's own `now` is).
fn now() -> SystemTime {
    at(secs(affinidi_time::now()))
}

/// Boundary-value-injected candidate timestamps: the extremes a document can
/// spell and points near them, the Unix epoch, and points near "now".
fn boundary_timestamps(now: SystemTime) -> Vec<SystemTime> {
    let one = Duration::from_secs(1);
    let day = Duration::from_secs(86_400);
    let mut v = vec![
        at(MIN_TS),
        at(MIN_TS) + one,
        at(MAX_TS),
        at(MAX_TS) - one,
        at(MAX_TS) - day * 30,
        at(MAX_TS) - day * 30 - Duration::from_secs(61),
        at(MAX_TS) - day * 30 - Duration::from_secs(59),
        UNIX_EPOCH,
        UNIX_EPOCH - one,
        now,
        now - one,
        now + one,
        now - DEFAULT_MAX_AGE,
        now - DEFAULT_MAX_AGE - one,
        now - DEFAULT_MAX_AGE + one,
        now - DEFAULT_EXPIRY_HORIZON,
        now + DEFAULT_EXPIRY_HORIZON,
        now + DEFAULT_SKEW,
        now + DEFAULT_SKEW + one,
    ];
    v.dedup();
    v
}

/// `true` for an `issued_at` a real wall clock running at `now` could ever
/// present to `validate_freshness` as "not future-dated" — i.e. the
/// precondition the realistic (HTTP-reachable) call order always guarantees
/// by the time `claim()`/`retention_end()`/`record_expiry()` run, because
/// `check()` calls `validate_freshness` first and `?`-short-circuits on
/// `Err`. Mirrors check (A) in `trust-tasks-rs`'s `validate_freshness`.
fn realistically_reachable(issued_at: Option<SystemTime>, now: SystemTime) -> bool {
    match issued_at {
        Some(i) => i <= now + DEFAULT_SKEW,
        None => true,
    }
}

// ============================================================================
// Part 1 — realistic (guard-first) call order: this IS the HTTP-reachable
// shape. Oracle: no panic, ever; Tier-2 invariants on `Ok`.
// ============================================================================

#[test]
fn realistic_boundary_matrix_through_the_guarded_order_never_panics() {
    let now = now();
    let stamps = boundary_timestamps(now);
    let policies = [
        ("default", default_policy()),
        ("consequential", consequential()),
    ];
    let mut ran = 0usize;
    let mut accepted = 0usize;
    let mut panics = Vec::new();
    for (name, policy) in &policies {
        for issued in stamps
            .iter()
            .copied()
            .map(Some)
            .chain(std::iter::once(None))
        {
            if !realistically_reachable(issued, now) {
                continue; // validate_freshness would have already refused this upstream of claim().
            }
            for expires in stamps
                .iter()
                .copied()
                .map(Some)
                .chain(std::iter::once(None))
            {
                ran += 1;
                let d = doc(issued, expires);
                let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    d.validate_freshness(now, policy)
                }));
                let verdict = match verdict {
                    Ok(v) => v,
                    Err(e) => {
                        panics.push(format!(
                            "validate_freshness panicked (policy={name}, issued_at={issued:?}, expires_at={expires:?}): {e:?}"
                        ));
                        continue;
                    }
                };
                if let Ok(()) = verdict {
                    accepted += 1;
                    if let (Some(i), Some(e)) = (issued, expires) {
                        assert!(
                            e > i,
                            "accepted expiresAt <= issuedAt: issued={i:?} expires={e:?}"
                        );
                    }
                    if let Some(i) = issued {
                        assert!(
                            i <= now + policy.skew,
                            "accepted a future-dated issuedAt beyond skew: {i:?} vs now={now:?}"
                        );
                    }
                    let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        policy.record_expiry(&d, now)
                    }));
                    match end {
                        Ok(_) => {}
                        Err(e) => panics.push(format!(
                            "record_expiry panicked after a successful validate_freshness on the \
                             guard-first order (policy={name}, issued_at={issued:?}, expires_at={expires:?}): {e:?}"
                        )),
                    }
                }
            }
        }
    }
    assert!(
        panics.is_empty(),
        "{} panic(s) on the realistic guard-first call order:\n{}",
        panics.len(),
        panics.join("\n")
    );
    eprintln!(
        "realistic_boundary_matrix: {ran} reachable combinations run, {accepted} accepted, 0 panics"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4000))]

    /// Property fuzz over randomized (bounded-to-representable,
    /// boundary-biased) timestamps, both policies, real `now`, restricted to
    /// `issued_at` values `validate_freshness`'s own future-dating guard
    /// would actually let through in production — i.e. the realistic,
    /// HTTP-reachable input space. `expires_at` is NOT restricted: it is
    /// compared, never added to, inside `validate_freshness`, and is the
    /// field the task brief calls out as attacker-controlled with no
    /// upstream bound.
    #[test]
    fn realistic_freshness_and_retention_never_panic(
        issued_present in any::<bool>(),
        issued_offset_secs in prop_oneof![
            1 => Just(-(MAX_TS - MIN_TS)), // effectively "as old as representable" once clamped below
            1 => Just(0i64),
            1 => Just(-1i64),
            1 => Just(-300i64),            // DEFAULT_MAX_AGE
            1 => Just(-301i64),
            1 => Just(-2_592_000i64),      // DEFAULT_EXPIRY_HORIZON (30d)
            10 => -100_000_000_000i64..=60i64, // random past, up to +60s (skew) future
        ],
        expires_present in any::<bool>(),
        expires_secs in prop_oneof![
            1 => Just(MIN_TS),
            1 => Just(MIN_TS + 1),
            1 => Just(MAX_TS),
            1 => Just(MAX_TS - 1),
            1 => Just(0i64),
            10 => MIN_TS..=MAX_TS,
        ],
        use_consequential in any::<bool>(),
    ) {
        let now = now();
        let policy = if use_consequential { consequential() } else { default_policy() };

        // Clamp into the representable range rather than reject — keeps every
        // generated case usable instead of burning the proptest global-reject
        // budget on out-of-range raw seconds.
        let issued = issued_present
            .then(|| at((secs(now) + issued_offset_secs).clamp(MIN_TS, MAX_TS)));
        let expires = expires_present.then(|| at(expires_secs.clamp(MIN_TS, MAX_TS)));

        prop_assume!(realistically_reachable(issued, now));

        let d = doc(issued, expires);

        let verdict = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            d.validate_freshness(now, &policy)
        }));
        let verdict = match verdict {
            Ok(v) => v,
            Err(e) => panic!(
                "validate_freshness panicked on the realistic guard-first order: issued={issued:?} expires={expires:?} consequential={use_consequential}: {e:?}"
            ),
        };

        if let Ok(()) = verdict {
            if let (Some(i), Some(e)) = (issued, expires) {
                prop_assert!(e > i, "accepted an expiresAt <= issuedAt");
            }
            if let Some(i) = issued {
                prop_assert!(i <= now + policy.skew, "accepted a too-far-future issuedAt");
            }

            // record_expiry is only ever reached in production once
            // validate_freshness has already said Ok — test it in exactly
            // that position, not before.
            let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                policy.record_expiry(&d, now)
            }));
            match end {
                Ok(_) => {}
                Err(e) => panic!(
                    "record_expiry panicked after a successful validate_freshness: issued={issued:?} expires={expires:?} consequential={use_consequential}: {e:?}"
                ),
            }
        }
    }

    /// The same instant written in another offset is the same instant: the
    /// generated type keeps each text (so `==` tells them apart), and the
    /// verdict must not.
    #[test]
    fn an_offset_does_not_change_the_verdict(
        issued_offset_secs in -400i64..=60i64,
        expires_after in prop_oneof![Just(None), (1i64..=3_000_000).prop_map(Some)],
        offset_minutes in prop_oneof![Just(330i32), Just(-480i32), Just(0i32), -1_439i32..=1_439],
        use_consequential in any::<bool>(),
    ) {
        let now = now();
        let policy = if use_consequential { consequential() } else { default_policy() };
        let issued = at(secs(now) + issued_offset_secs);
        let expires = expires_after.map(|d| at(secs(issued) + d));
        let utc = doc(Some(issued), expires);
        let mut shifted = utc.clone();
        shifted.issued_at = Some(in_offset(issued, offset_minutes));
        shifted.expires_at = expires.map(|e| in_offset(e, offset_minutes));
        prop_assert_eq!(
            utc.validate_freshness(now, &policy).is_ok(),
            shifted.validate_freshness(now, &policy).is_ok()
        );
        prop_assert_eq!(policy.record_expiry(&utc, now), policy.record_expiry(&shifted, now));
    }
}

/// `t` written as RFC 3339 at `offset_minutes` east of UTC.
fn in_offset(t: SystemTime, offset_minutes: i32) -> Rfc3339Timestamp {
    let local = secs(t) + i64::from(offset_minutes) * 60;
    let base = affinidi_time::format_rfc3339_secs(at(local)).unwrap();
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let m = offset_minutes.unsigned_abs();
    let text = format!(
        "{}{sign}{:02}:{:02}",
        base.trim_end_matches('Z'),
        m / 60,
        m % 60
    );
    let parsed = Rfc3339Timestamp::parse(text).unwrap();
    assert_eq!(parsed.system_time(), t);
    parsed
}

// ============================================================================
// Part 2 — differential oracle on record_expiry's documented formula.
// ============================================================================

/// Independent reference, using ONLY `checked_*` arithmetic, of
/// `FreshnessPolicy::record_expiry`'s documented three-branch behaviour
/// (trust-tasks-rs `freshness.rs` doc comment on `record_expiry`). This
/// reference can never itself panic or silently wrap, which is what lets it
/// serve as the oracle for whether the live implementation diverges —
/// including by panicking where this does not.
fn reference_record_expiry(
    policy: &FreshnessPolicy,
    issued_at: Option<SystemTime>,
    expires_at: Option<SystemTime>,
    now: SystemTime,
) -> Option<SystemTime> {
    if let Some(expires_at) = expires_at {
        let horizon_end = policy
            .expiry_horizon
            .zip(issued_at)
            .and_then(|(h, i)| i.checked_add(h));
        return Some(match horizon_end {
            Some(he) if expires_at > he => return he.checked_add(policy.skew),
            _ => expires_at,
        });
    }
    let max_age = policy.max_age?;
    issued_at
        .unwrap_or(now)
        .checked_add(max_age)?
        .checked_add(policy.skew)
}

#[test]
fn record_expiry_matches_its_documented_formula() {
    let now = now();
    let stamps = boundary_timestamps(now);
    let mut matched = 0usize;
    let mut unexpected_divergence = Vec::new();
    let mut live_panics = Vec::new();
    for policy in [default_policy(), consequential()] {
        for issued in stamps
            .iter()
            .copied()
            .map(Some)
            .chain(std::iter::once(None))
        {
            for expires in stamps
                .iter()
                .copied()
                .map(Some)
                .chain(std::iter::once(None))
            {
                if let (Some(i), Some(e)) = (issued, expires) {
                    if e <= i {
                        continue; // not a validly-ordered pair; not what record_expiry documents.
                    }
                }
                let d = doc(issued, expires);
                let expected = reference_record_expiry(&policy, issued, expires, now);
                let actual = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    policy.record_expiry(&d, now)
                }));
                match actual {
                    Ok(actual) => {
                        if actual == expected {
                            matched += 1;
                        } else {
                            unexpected_divergence.push(format!(
                                "issued={issued:?} expires={expires:?} skew={:?} expected={expected:?} actual={actual:?}",
                                policy.skew
                            ));
                        }
                    }
                    Err(_) => {
                        // Acceptable only where there is no representable
                        // answer, i.e. the checked reference is `None` too
                        // (asserted below). 0.46 uses checked arithmetic, so
                        // this should not happen at all.
                        if expected.is_some() {
                            unexpected_divergence.push(format!(
                                "record_expiry panicked where a representable answer exists: \
                                 issued={issued:?} expires={expires:?} skew={:?} expected={expected:?}",
                                policy.skew
                            ));
                            continue;
                        }
                        live_panics.push(format!(
                            "issued={issued:?} expires={expires:?} skew={:?} reference_result={expected:?}",
                            policy.skew
                        ));
                    }
                }
            }
        }
    }
    eprintln!(
        "record_expiry differential: {matched} matched exactly, {} divergent, \
         {} overflow panics with no representable answer",
        unexpected_divergence.len(),
        live_panics.len()
    );
    assert!(
        unexpected_divergence.is_empty(),
        "record_expiry diverged from its documented formula:\n{}",
        unexpected_divergence.join("\n")
    );
}

// ============================================================================
// Part 3 — why `retention_end`'s fallback formula cannot be reached with an
// overflowing instant in production.
// ============================================================================

/// First reason: the guard that runs first in production (`now` is the real
/// wall clock, nowhere near the year 9999) rejects a document stamped at the
/// end of the representable range as future-dated, before any retention
/// arithmetic runs.
#[test]
fn freshness_guard_rejects_an_issued_at_at_the_end_of_the_range() {
    let near_max = at(MAX_TS) - Duration::from_secs(30);
    let now = now();
    for policy in [default_policy(), consequential()] {
        let d = doc(Some(near_max), None);
        assert!(
            d.validate_freshness(now, &policy).is_err(),
            "a document stamped near 9999-12-31T23:59:59Z must be rejected as \
             future-dated before any retention arithmetic runs"
        );
    }
}

/// Second, independent reason: the fallback formula is dead code for a
/// recorded (consequential) task: `record_expiry` never returns `None` for
/// `consequential()`, because `consequential()` always sets `max_age` and
/// every instant a document can spell has room for it. Exhaustive over the
/// boundary matrix, standing in for the infinite-domain claim ("for every
/// `doc`").
#[test]
fn consequential_record_expiry_never_returns_none() {
    let now = now();
    let stamps = boundary_timestamps(now);
    let policy = consequential();
    for issued in stamps
        .iter()
        .copied()
        .map(Some)
        .chain(std::iter::once(None))
    {
        for expires in stamps
            .iter()
            .copied()
            .map(Some)
            .chain(std::iter::once(None))
        {
            let d = doc(issued, expires);
            let end = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                policy.record_expiry(&d, now)
            }))
            .expect("record_expiry uses checked arithmetic and must not panic");
            assert!(
                end.is_some(),
                "record_expiry returned None for consequential() — the max_age \
                 invariant that keeps retention_end's fallback formula dead \
                 code just broke (issued={issued:?}, expires={expires:?})"
            );
        }
    }
}
