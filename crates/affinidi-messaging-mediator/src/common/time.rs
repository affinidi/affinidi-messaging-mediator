//! Time helpers for the mediator, over std time types.
//!
//! Re-exports the safe clock readers from
//! [`affinidi_messaging_mediator_common::time`] (kept here for the many call
//! sites under `crate::common::time::*`), and the RFC 3339 forms the mediator
//! writes into responses, monitor events and logs.
//!
//! Every form here is the one the mediator wrote when its timestamps were
//! `chrono` values, byte for byte, so nothing a client, a stored record or a
//! log parser reads changes form:
//!
//! - [`rfc3339`]: a timestamp field serialized by serde (chrono's
//!   `DateTime<Utc>` serde form): UTC, `Z`, and 0, 3, 6 or 9 fractional
//!   digits, as many as the instant needs.
//! - [`rfc3339_secs`] / [`rfc3339_at_unix_secs`]: whole seconds, `Z`
//!   (chrono's `to_rfc3339_opts(SecondsFormat::Secs, true)`).
//! - [`plain_utc_secs`]: `YYYY-MM-DD HH:MM:SS`, UTC (the health check).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use affinidi_messaging_mediator_common::time::{unix_timestamp_millis, unix_timestamp_secs};

/// The text written for an instant RFC 3339 cannot show (a year past 9999):
/// the Unix epoch, as the chrono code fell back to its default there.
const EPOCH_TEXT: &str = "1970-01-01T00:00:00Z";

/// `at` as a serialized timestamp: UTC, `Z`, with as many fractional digits
/// (0, 3, 6 or 9) as it needs. This is how chrono serialized a
/// `DateTime<Utc>`.
pub fn rfc3339(at: SystemTime) -> String {
    affinidi_time::format_rfc3339(at).unwrap_or_else(|_| EPOCH_TEXT.to_string())
}

/// `at` in whole seconds, UTC, `Z` (`2026-01-01T00:00:00Z`). Any fraction is
/// dropped.
pub fn rfc3339_secs(at: SystemTime) -> String {
    affinidi_time::format_rfc3339_secs(at).unwrap_or_else(|_| EPOCH_TEXT.to_string())
}

/// Unix seconds as [`rfc3339_secs`] writes them.
pub fn rfc3339_at_unix_secs(secs: u64) -> String {
    rfc3339_secs(from_unix_secs(secs))
}

/// Unix milliseconds as [`rfc3339`] writes them (`.mmm` only when the
/// milliseconds are not zero).
pub fn rfc3339_at_unix_millis(millis: u64) -> String {
    UNIX_EPOCH
        .checked_add(Duration::from_millis(millis))
        .map_or_else(|| EPOCH_TEXT.to_string(), rfc3339)
}

/// `at` as `YYYY-MM-DD HH:MM:SS` in UTC (chrono's `%Y-%m-%d %H:%M:%S`).
pub fn plain_utc_secs(at: SystemTime) -> String {
    let text = rfc3339_secs(at);
    text.trim_end_matches('Z').replacen('T', " ", 1)
}

/// Whole Unix seconds of `at`, `0` before the epoch.
pub fn unix_secs(at: SystemTime) -> u64 {
    affinidi_time::unix_seconds(at).max(0) as u64
}

/// The instant `secs` Unix seconds name. Saturates far in the future rather
/// than panicking.
pub fn from_unix_secs(secs: u64) -> SystemTime {
    UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .unwrap_or(UNIX_EPOCH)
}

/// Whole seconds from `earlier` to `later`, negative if `later` is earlier
/// (chrono's `(later - earlier).num_seconds()`: truncated toward zero).
pub fn signed_secs_between(later: SystemTime, earlier: SystemTime) -> i64 {
    match later.duration_since(earlier) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64, nanos: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, nanos)
    }

    /// The texts below are what chrono 0.4 wrote for the same instants
    /// (`serde_json::to_string(&DateTime<Utc>)`, `to_rfc3339_opts(Secs,
    /// true)`, `format("%Y-%m-%d %H:%M:%S")`), so every
    /// response field, monitor event and log line keeps its form.
    #[test]
    fn writes_what_chrono_wrote() {
        // serde form: fraction only when present, at 3/6/9 digits.
        assert_eq!(rfc3339(at(1_800_000_000, 0)), "2027-01-15T08:00:00Z");
        assert_eq!(
            rfc3339(at(1_800_000_000, 123_000_000)),
            "2027-01-15T08:00:00.123Z"
        );
        assert_eq!(
            rfc3339(at(1_800_000_000, 123_456_000)),
            "2027-01-15T08:00:00.123456Z"
        );
        assert_eq!(
            rfc3339(at(1_800_000_000, 123_456_789)),
            "2027-01-15T08:00:00.123456789Z"
        );
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");

        // SecondsFormat::Secs, use_z = true.
        assert_eq!(
            rfc3339_secs(at(1_800_000_000, 999_999_999)),
            "2027-01-15T08:00:00Z"
        );
        assert_eq!(rfc3339_at_unix_secs(1_700_000_000), "2023-11-14T22:13:20Z");

        // DateTime::from_timestamp_millis(..) serialized.
        assert_eq!(
            rfc3339_at_unix_millis(1_700_000_000_123),
            "2023-11-14T22:13:20.123Z"
        );
        assert_eq!(
            rfc3339_at_unix_millis(1_700_000_000_000),
            "2023-11-14T22:13:20Z"
        );

        // format("%Y-%m-%d %H:%M:%S").
        assert_eq!(plain_utc_secs(at(1_800_000_000, 7)), "2027-01-15 08:00:00");
    }

    #[test]
    fn out_of_range_falls_back_to_the_epoch() {
        // Year 10000+: chrono's `from_timestamp(..).unwrap_or_default()` call
        // sites fell back to the epoch only past its own range; RFC 3339
        // cannot write these years at all.
        assert_eq!(rfc3339_at_unix_secs(253_402_300_800), EPOCH_TEXT);
        assert_eq!(rfc3339_at_unix_secs(u64::MAX), EPOCH_TEXT);
        assert_eq!(rfc3339_at_unix_millis(u64::MAX), EPOCH_TEXT);
    }

    #[test]
    fn seconds_between_truncate_like_chrono() {
        let a = at(100, 900_000_000);
        let b = at(98, 0);
        assert_eq!(signed_secs_between(a, b), 2);
        assert_eq!(signed_secs_between(b, a), -2);
        assert_eq!(unix_secs(a), 100);
        assert_eq!(unix_secs(UNIX_EPOCH - Duration::from_secs(5)), 0);
    }
}
