//! Queue-depth gates shared by every path that stores a message.
//!
//! These used to live in `protocols::routing`, which exists only in a
//! `didcomm` build and is reached only by a `forward`. That left **direct
//! delivery** (a client sending an already-packed envelope to a local
//! recipient) and the **TSP bridge** storing to a recipient's inbox with no
//! depth limit of any kind — not the sender total, not the recipient total,
//! and not the per-relationship count added for VTI-29. A sender using the
//! direct path could therefore fill any inbox without bound, and the fix for
//! VTI-29 did not reach it.
//!
//! So they live here, outside the `didcomm` gate, and identify a message by
//! `msg_id` rather than by a `Message` — the direct path has an opaque
//! envelope, not a parsed message.
//!
//! **Mediator-generated replies are exempt**, and that exemption is
//! load-bearing rather than a convenience: they are how a client is told its
//! queue is full. Gating them means a full inbox becomes an unreportable
//! inbox, and the peer sees a silence it cannot distinguish from a dead
//! mediator.

use crate::error_codes;
use affinidi_messaging_mediator_common::errors::MediatorError;
use affinidi_messaging_sdk::messages::problem_report::{ProblemReportScope, ProblemReportSorter};
use affinidi_messaging_sdk::protocols::mediator::accounts::Account;
use http::StatusCode;

use crate::SharedData;
use crate::common::config::LimitsConfig;
use crate::common::metrics::names;
use crate::common::session::Session;

/// Gate label for [`names::QUEUE_LIMIT_REFUSALS_TOTAL`]. Four fixed values,
/// so the label is cardinality-safe: it never carries a DID.
const GATE_PEER: &str = "peer";
const GATE_PEER_BUSY: &str = "peer_busy";
const GATE_SENDER: &str = "sender";
const GATE_RECIPIENT: &str = "recipient";

/// Count one refusal by the gate that made it.
///
/// Counted here rather than at the call sites so that a gate cannot be added
/// later and refuse silently — every `return Err` below goes through this.
/// Without it a refusal left only a `warn!`, which is legible to somebody
/// already reading logs for the DID in question and to nobody else.
///
/// Each refusal is also logged through
/// [`crate::log_events::queue_refused`]: one `event="queue.refused"` WARN per
/// (gate, sender, recipient) a minute, carrying the count it stands for. A
/// sender retrying into a full queue every few seconds used to write two WARN
/// lines per attempt.
fn count_refusal(gate: &'static str) {
    metrics::counter!(names::QUEUE_LIMIT_REFUSALS_TOTAL, "gate" => gate).increment(1);
}

/// Whether adding `incoming` messages to a queue already holding `queued`
/// would take it past `limit`: a limit of N admits N messages. `-1` means
/// "unlimited"; any other negative limit admits nothing (configuration refuses
/// one at load, so only a stored per-account override can carry it).
/// `ephemeral` forwards (live-stream only) never count against a queue.
pub(crate) fn queue_at_capacity(queued: u32, incoming: usize, limit: i32, ephemeral: bool) -> bool {
    if limit == -1 || ephemeral {
        return false;
    }
    let limit = u64::try_from(limit).unwrap_or(0);
    u64::from(queued).saturating_add(incoming as u64) > limit
}

/// Reject the forward when the sender already has too many messages queued
/// **for this one recipient**.
///
/// This is the gate that catches a sender flooding a peer. The per-DID totals
/// below cannot: a community holding one uncollected membership card for each
/// of two hundred members presents identically to a sender aiming two hundred
/// messages at one victim, so capping the total silences the community because
/// *its members* went offline. That is the failure this function exists to
/// stop — it moves only when one relationship is genuinely over-full.
///
/// Inert when the backend does not track per-pair counts (the trait default
/// returns 0) or when the limit is `-1`. `ephemeral` forwards (live-stream
/// only) bypass queue accounting entirely, as with the other gates.
///
/// Returns how many messages the sender has queued for this recipient, or
/// `None` where the limit does not apply and nothing was read;
/// [`validate_busy_queue_limit`] takes it.
pub(crate) async fn validate_peer_queue_limit(
    msg_id: Option<&str>,
    from_did_hash: &str,
    next_did_hash: &str,
    attachment_count: usize,
    ephemeral: bool,
    state: &SharedData,
    session: &Session,
) -> Result<Option<u32>, MediatorError> {
    let limit = state.limits().queued_send_messages_per_peer;
    if limit == -1 || ephemeral {
        return Ok(None);
    }
    let queued = state
        .database
        .peer_queue_count(from_did_hash, next_did_hash)
        .await?;
    if queue_at_capacity(queued, attachment_count, limit, ephemeral) {
        count_refusal(GATE_PEER);
        crate::log_events::queue_refused(GATE_PEER, &session.did_hash, next_did_hash);
        return Err(MediatorError::problem(
            error_codes::PEER_QUEUE_FULL,
            &session.session_id,
            msg_id.map(str::to_string),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "limits.queue.peer",
            "Too many messages already waiting for this recipient",
            vec![],
            StatusCode::SERVICE_UNAVAILABLE,
        ));
    }
    Ok(Some(queued))
}

/// The per-relationship limit for an inbox holding `queued` of `receive_limit`
/// messages, or `None` while it is not busy or when the limit is off.
///
/// `queued_send_messages_per_peer_busy` is stated for an inbox of `inbox_size`
/// messages, so an account with its own receive limit gets it in proportion:
/// the same share of its queue, at least one message.
fn busy_peer_limit(
    limits: &LimitsConfig,
    inbox_size: i32,
    queued: u32,
    receive_limit: i32,
) -> Option<i32> {
    let share = i64::from(limits.queued_send_messages_per_peer_busy);
    let percent = i64::from(limits.queued_receive_busy_percent);
    let per_peer = limits.queued_send_messages_per_peer;
    let receive = i64::from(receive_limit);
    if share <= 0 || percent == 0 || per_peer < 0 || receive <= 0 {
        return None;
    }
    if i64::from(queued) * 100 < receive * percent {
        return None;
    }
    let scaled = match i64::from(inbox_size) {
        size if size > 0 => (share * receive / size).max(1),
        _ => share,
    };
    Some(i32::try_from(scaled).unwrap_or(i32::MAX).min(per_peer))
}

/// Refuse a new message when the recipient's inbox is busy and its sender
/// already holds its share of it. This shares a recipient's queue fairly
/// between its senders.
///
/// `from_queued` is what [`validate_peer_queue_limit`] read. Both counts cover
/// what is queued now, whichever mediator instance queued it. Nothing queued is
/// removed: a sender over its share when the inbox becomes busy keeps its
/// messages and is refused until enough are collected.
///
/// The refusal carries the problem code of a full recipient queue, since it is
/// the recipient's queue as a whole that is filling, under its own number and
/// comment. `limits.queue.peer` would be wrong: a sender takes that to mean
/// that this recipient has stopped collecting.
///
/// Not applied to a message this mediator wrote or re-sealed, to one with no
/// sender, or on a relay session. There a peer mediator may stand for all its
/// users, and an older one takes a 503 as its next hop failing and holds back
/// everything it has for this mediator.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_busy_queue_limit(
    msg_id: Option<&str>,
    from_did_hash: &str,
    from_queued: Option<u32>,
    next_account: &Account,
    next_did_hash: &str,
    attachment_count: usize,
    state: &SharedData,
    session: &Session,
) -> Result<(), MediatorError> {
    let Some(from_queued) = from_queued else {
        return Ok(());
    };
    if !session.authenticated
        || from_did_hash.is_empty()
        || from_did_hash == state.config.mediator_did_hash
    {
        return Ok(());
    }
    let limits = state.limits();
    let receive_limit = next_account
        .queue_receive_limit
        .unwrap_or(limits.queued_receive_messages_soft);
    let Some(limit) = busy_peer_limit(
        &limits,
        // As configured: a `config/patch` of the receive limit changes the
        // size of the inboxes, not the size the share is stated for.
        state.config.limits.queued_receive_messages_soft,
        next_account.receive_queue_count,
        receive_limit,
    ) else {
        return Ok(());
    };
    if queue_at_capacity(from_queued, attachment_count, limit, false) {
        count_refusal(GATE_PEER_BUSY);
        crate::log_events::queue_refused(GATE_PEER_BUSY, &session.did_hash, next_did_hash);
        return Err(MediatorError::problem(
            error_codes::RECIPIENT_QUEUE_BUSY,
            &session.session_id,
            msg_id.map(str::to_string),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "limits.queue.recipient",
            "The recipient's queue is busy, and this sender already has its share of it waiting",
            vec![],
            StatusCode::SERVICE_UNAVAILABLE,
        ));
    }
    Ok(())
}

/// Reject the forward when the sender already has too many messages queued.
/// `ephemeral` forwards (live-stream only) bypass the queue accounting.
///
/// A **coarse ceiling only** — see [`validate_peer_queue_limit`], which is the
/// gate that distinguishes flooding from fan-out. This one cannot, so its
/// default sits high enough not to catch legitimate fan-out. It is deliberately
/// not the mediator's storage bound either: every queued message is counted in
/// exactly one recipient's inbox, so the per-recipient caps already bound total
/// storage on their own.
pub(crate) fn validate_sender_queue_limit(
    msg_id: Option<&str>,
    from_account: &Account,
    attachment_count: usize,
    ephemeral: bool,
    state: &SharedData,
    session: &Session,
) -> Result<(), MediatorError> {
    let send_limit = from_account
        .queue_send_limit
        .unwrap_or(state.limits().queued_send_messages_soft);
    if queue_at_capacity(
        from_account.send_queue_count,
        attachment_count,
        send_limit,
        ephemeral,
    ) {
        count_refusal(GATE_SENDER);
        crate::log_events::queue_refused(GATE_SENDER, &session.did_hash, "");
        return Err(MediatorError::problem(
            error_codes::SENDER_QUEUE_FULL,
            &session.session_id,
            msg_id.map(str::to_string),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "limits.queue.sender",
            "Sender has too many messages waiting to be delivered",
            vec![],
            StatusCode::SERVICE_UNAVAILABLE,
        ));
    }
    Ok(())
}

/// Reject the forward when the recipient (next hop) already has too many
/// messages queued. Bypassed for `ephemeral` forwards.
pub(crate) fn validate_recipient_queue_limit(
    msg_id: Option<&str>,
    next_account: &Account,
    next_did_hash: &str,
    attachment_count: usize,
    ephemeral: bool,
    state: &SharedData,
    session: &Session,
) -> Result<(), MediatorError> {
    let recv_limit = next_account
        .queue_receive_limit
        .unwrap_or(state.limits().queued_receive_messages_soft);
    if queue_at_capacity(
        next_account.receive_queue_count,
        attachment_count,
        recv_limit,
        ephemeral,
    ) {
        count_refusal(GATE_RECIPIENT);
        crate::log_events::queue_refused(GATE_RECIPIENT, &session.did_hash, next_did_hash);
        return Err(MediatorError::problem(
            error_codes::RECIPIENT_QUEUE_FULL,
            &session.session_id,
            msg_id.map(str::to_string),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "limits.queue.recipient",
            "Recipient (next) has too many messages waiting to be delivered",
            vec![],
            StatusCode::SERVICE_UNAVAILABLE,
        ));
    }
    Ok(())
}

/// Run every queue gate for one `from -> to` store, fetching the two account
/// records the gates read.
///
/// The forward path calls the gates directly — it has already resolved
/// both accounts and must not re-read them, since resolving the sender there
/// can auto-register it. This wrapper is for the paths that have only hashes:
/// direct delivery and the TSP bridge.
///
/// An account the mediator has never seen resolves to [`Account::default`],
/// whose `queue_*_limit` are `None`, so the gates fall back to the configured
/// defaults exactly as they do for a known account with no override.
pub(crate) async fn validate_store_queue_limits(
    state: &SharedData,
    session: &Session,
    msg_id: Option<&str>,
    from_did_hash: &str,
    to_did_hash: &str,
) -> Result<(), MediatorError> {
    let from_account = state
        .database
        .account_get(from_did_hash)
        .await?
        .unwrap_or_default();
    let to_account = state
        .database
        .account_get(to_did_hash)
        .await?
        .unwrap_or_default();

    // One message, no attachments to account for separately: the direct path
    // stores a single opaque envelope, where a forward may carry several.
    let attachment_count = 1;
    // `ephemeral` is a forward-only concept (live-stream-only delivery that
    // bypasses the queue). A stored message is by definition not ephemeral.
    let ephemeral = false;

    let from_queued = validate_peer_queue_limit(
        msg_id,
        from_did_hash,
        to_did_hash,
        attachment_count,
        ephemeral,
        state,
        session,
    )
    .await?;
    validate_sender_queue_limit(
        msg_id,
        &from_account,
        attachment_count,
        ephemeral,
        state,
        session,
    )?;
    validate_recipient_queue_limit(
        msg_id,
        &to_account,
        to_did_hash,
        attachment_count,
        ephemeral,
        state,
        session,
    )?;
    validate_busy_queue_limit(
        msg_id,
        from_did_hash,
        from_queued,
        &to_account,
        to_did_hash,
        attachment_count,
        state,
        session,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_busy_limit_starts_at_the_configured_share_of_the_inbox() {
        let limits = LimitsConfig::default();
        assert_eq!(busy_peer_limit(&limits, 200, 99, 200), None);
        assert_eq!(busy_peer_limit(&limits, 200, 100, 200), Some(10));
        assert_eq!(busy_peer_limit(&limits, 200, 5_000, 200), Some(10));
        // An account with its own receive limit: the same share of its queue,
        // no more than the ordinary limit and no less than one message.
        assert_eq!(busy_peer_limit(&limits, 200, 199, 400), None);
        assert_eq!(busy_peer_limit(&limits, 200, 200, 400), Some(20));
        assert_eq!(busy_peer_limit(&limits, 200, 5_000, 10_000), Some(50));
        assert_eq!(busy_peer_limit(&limits, 200, 5, 10), Some(1));
        // An odd limit counts as busy from half, not from just below it.
        assert_eq!(busy_peer_limit(&limits, 200, 2, 5), None);
        assert_eq!(busy_peer_limit(&limits, 200, 3, 5), Some(1));
        // No limit to be a share of, and one that already admits nothing.
        assert_eq!(busy_peer_limit(&limits, 200, u32::MAX, -1), None);
        assert_eq!(busy_peer_limit(&limits, 200, u32::MAX, 0), None);
        // The top of the range.
        assert_eq!(busy_peer_limit(&limits, 200, u32::MAX, i32::MAX), Some(50));
    }

    #[test]
    fn the_busy_limit_can_be_turned_off() {
        let off = |change: fn(&mut LimitsConfig)| {
            let mut limits = LimitsConfig::default();
            change(&mut limits);
            assert_eq!(busy_peer_limit(&limits, 200, 200, 200), None);
        };
        off(|l| l.queued_send_messages_per_peer_busy = 0);
        off(|l| l.queued_send_messages_per_peer_busy = -1);
        off(|l| l.queued_receive_busy_percent = 0);
        // The operator removed the per-sender limit altogether.
        off(|l| l.queued_send_messages_per_peer = -1);
    }

    #[test]
    fn the_busy_limit_without_a_default_inbox_size_is_not_scaled() {
        let limits = LimitsConfig::default();
        assert_eq!(busy_peer_limit(&limits, -1, 500, 1_000), Some(10));
    }

    #[test]
    fn queue_at_capacity_logic() {
        // `-1` means unlimited — never at capacity, even when massively over.
        assert!(!queue_at_capacity(1_000, 1_000, -1, false));
        // Ephemeral (live-stream) forwards bypass queue accounting entirely.
        assert!(!queue_at_capacity(1_000, 1_000, 10, true));
        // Strictly under the limit.
        assert!(!queue_at_capacity(5, 4, 10, false)); // 9 <= 10
        // Reaching the limit exactly is admitted: a limit of N admits N.
        assert!(!queue_at_capacity(5, 5, 10, false)); // 10 <= 10
        assert!(!queue_at_capacity(0, 1, 1, false)); // a limit of 1 admits one
        assert!(queue_at_capacity(1, 1, 1, false)); // ...and not a second
        // Over the limit.
        assert!(queue_at_capacity(20, 1, 10, false)); // 21 > 10
        assert!(queue_at_capacity(10, 1, 10, false)); // 11 > 10
        // A limit of 0 admits nothing.
        assert!(queue_at_capacity(0, 1, 0, false));
        // A negative limit other than -1 admits nothing, rather than casting
        // to about four billion.
        assert!(queue_at_capacity(0, 1, -5, false));
        // No overflow at the top of the range.
        assert!(queue_at_capacity(u32::MAX, usize::MAX, i32::MAX, false));
    }
}
