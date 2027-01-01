use crate::common::authz::{self, Capability};
use crate::common::storage_timeout::with_storage_timeout;
use crate::error_codes;
use crate::messages::queue_limits::{
    validate_busy_queue_limit, validate_peer_queue_limit, validate_recipient_queue_limit,
    validate_sender_queue_limit,
};
// Shared with the TSP relay path in `messages::inbound`, which cannot reach into
// this module: `protocols` only exists in a `didcomm` build.
use crate::server::uri_points_at_self;

use crate::didcomm_compat::MetaEnvelope;
use crate::{
    SharedData,
    common::session::Session,
    messages::{
        ProcessMessageResponse,
        error_response::generate_error_response,
        store::{store_forwarded_message, store_message},
    },
};
use affinidi_did_common::Document;
use affinidi_messaging_didcomm::message::{Attachment, Message};
use affinidi_messaging_mediator_common::errors::MediatorError;
use affinidi_messaging_mediator_common::store::types::ForwardQueueEntry;
use affinidi_messaging_mediator_common::tasks::forwarding::{
    EgressPolicy, RelayMode,
    peer_text::{escape_controls, sanitize},
    vet_forward_endpoint,
};
use affinidi_messaging_sdk::messages::compat::UnpackMetadata;
use affinidi_messaging_sdk::{
    messages::problem_report::{ProblemReport, ProblemReportScope, ProblemReportSorter},
    protocols::mediator::{accounts::Account, acls::MediatorACLSet},
};
use base64::prelude::*;
use http::StatusCode;
use serde::Deserialize;
use tracing::{Instrument, debug, info, span, warn};
use uuid::Uuid;

// Reads the body of an incoming forward message
#[derive(Default, Deserialize)]
struct ForwardRequest {
    next: Option<String>, // Defaults to true
}

/// The ACL a forward sender with no account on this mediator is checked
/// against. Nothing is stored for such a sender: the ACL applies to this one
/// forward.
///
/// Least privilege: `SEND_FORWARDED` (the single capability the forward gate
/// consumes) and nothing else — and only when `global_acl_default` itself
/// grants it, so a non-relay mediator refuses the forward.
fn relay_sender_acls(global_acl_default: &MediatorACLSet) -> MediatorACLSet {
    let mut acls = MediatorACLSet::from_string_ruleset("DENY_ALL").unwrap_or_default();
    if authz::grants(global_acl_default, Capability::SendForwarded) {
        // admin = true so the bit can be set on a fresh deny-all set; the
        // self-change flag stays false (an operator/admin governs it later).
        let _ = acls.set_send_forwarded(true, false, true);
    }
    acls
}

/// A forward's `delay_milli`: absent is 0; otherwise a whole number of
/// milliseconds in `0..=limit_ms`. Anything else is `Err`.
fn parse_delay_milli(value: Option<&serde_json::Value>, limit_ms: i64) -> Result<i64, ()> {
    match value {
        None => Ok(0),
        Some(v) => match v.as_i64() {
            Some(ms) if (0..=limit_ms).contains(&ms) => Ok(ms),
            _ => Err(()),
        },
    }
}

/// A store failure while handling forward `msg`: 503, so the sender retries.
fn storage_error(session: &Session, msg: &Message, e: &impl std::fmt::Display) -> MediatorError {
    storage_error_with_log(session, msg, e, format!("Database transaction error: {e}"))
}

/// [`storage_error`] with a log line naming what failed.
fn storage_error_with_log(
    session: &Session,
    msg: &Message,
    e: &impl std::fmt::Display,
    log: String,
) -> MediatorError {
    MediatorError::problem_with_log(
        error_codes::DB_OPERATION_ERROR,
        &session.session_id,
        Some(msg.id.to_string()),
        ProblemReportSorter::Error,
        ProblemReportScope::Protocol,
        "me.res.storage.error",
        "Database transaction error: {1}",
        vec![e.to_string()],
        StatusCode::SERVICE_UNAVAILABLE,
        log,
    )
}

/// An ephemeral forward whose recipient has no live stream: not delivered,
/// and not queued either.
fn recipient_not_live(session: &Session, msg_id: &str) -> MediatorError {
    MediatorError::problem(
        error_codes::DELIVERY_NOT_LIVE,
        &session.session_id,
        Some(msg_id.to_string()),
        ProblemReportSorter::Warning,
        ProblemReportScope::Message,
        "delivery.not_live",
        "Message not delivered: recipient not live (an ephemeral message is never queued)",
        vec![],
        StatusCode::NOT_FOUND,
    )
}

tokio::task_local! {
    /// The hop count an authenticated peer mediator carried on the re-wrap
    /// layers peeled off the message being handled (see
    /// `peel_relay_rewrap_layers`).
    static RELAY_HOP_FLOOR: u32;
}

/// Run `f` with `floor` as the hop count of the relay that delivered the
/// message it handles. Only a peer mediator authenticated on a re-wrap layer
/// sets one; everything else runs at 0.
///
/// A forward's own `hop_count` is never read: it is set by its sender, who
/// could set it low to defeat loop detection. In `Blind` relay mode nothing
/// carries the count between mediators, so loop detection across mediators
/// needs `Rewrap` mode.
pub(crate) async fn with_relay_hop_floor<F: std::future::Future>(floor: u32, f: F) -> F::Output {
    // Boxed: `f` is the rest of an inbound handler, and a scope around it
    // inline would add its whole size to the caller's stack.
    RELAY_HOP_FLOOR.scope(floor, Box::pin(f)).await
}

fn relay_hop_floor() -> u32 {
    RELAY_HOP_FLOOR.try_with(|f| *f).unwrap_or(0)
}

/// The `hop_count` a peer mediator's re-wrap layer carries, saturated to
/// `u32`: never wrapped, so a huge count stays huge.
pub(crate) fn layer_hop_count(msg: &Message) -> u32 {
    msg.extra
        .get("hop_count")
        .and_then(|v| v.as_u64())
        .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX))
}

/// Re-wrap an inner forward envelope for relay to a remote peer mediator
/// ([`RelayMode::Rewrap`]).
///
/// Produces a fresh `forward` whose single attachment is `inner`, authcrypted
/// FROM this mediator TO `next` (the peer mediator — [`RemoteHop::relay_to`],
/// which for a single forward is not the forward's own `next`) and carrying the running
/// `hop_count`. The peer mediator authenticates *this* mediator as the sender
/// (which is what makes its trusted-peer allowlist possible), sees that
/// `next == its own DID`, and peels the attachment to continue routing. Because
/// the inner envelope is now ciphertext inside this layer, on-wire observers
/// between the two mediators no longer see the original sender's key id (which
/// authcrypt otherwise carries, in the clear, in the inner JWE header).
async fn rewrap_for_relay(
    state: &SharedData,
    session: &Session,
    inner: &str,
    next: &str,
    hop_count: u32,
) -> Result<String, MediatorError> {
    let attachment = Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(inner)).finalize();
    let mut forward = Message::build(
        Uuid::new_v4().to_string(),
        "https://didcomm.org/routing/2.0/forward".to_owned(),
        serde_json::json!({ "next": next }),
    )
    .to(next.to_owned())
    .from(state.config.mediator_did.clone())
    .attachment(attachment)
    .finalize();
    // Carry the running hop count so the peer mediator continues loop detection
    // across the re-wrap rather than resetting it.
    forward
        .extra
        .insert("hop_count".to_string(), serde_json::json!(hop_count));

    crate::didcomm_compat::pack_encrypted(
        &forward,
        next,
        Some(&state.config.mediator_did),
        &state.did_resolver,
        &*state.config.security.mediator_secrets,
    )
    .await
    .map(|(packed, _)| packed)
    .map_err(|e| {
        MediatorError::problem_with_log(
            error_codes::MESSAGE_PACK_ERROR,
            &session.session_id,
            None,
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "message.pack",
            "Couldn't re-wrap forward for relay: {1}",
            vec![e.clone()],
            StatusCode::BAD_REQUEST,
            format!("Couldn't re-wrap forward for relay: {e}"),
        )
    })
}

/// If `msg` is a relay re-wrap layer — a `forward` whose `next` hop is this
/// mediator itself (the envelope produced by [`rewrap_for_relay`] on a peer) —
/// decode and return its inner attachment (the envelope to continue processing).
///
/// Returns `None` for any other message, including an ordinary `forward` bound
/// for a different next hop, so non-relay traffic is never altered.
pub(crate) fn rewrap_inner_attachment(mediator_did: &str, msg: &Message) -> Option<String> {
    if msg.typ != "https://didcomm.org/routing/2.0/forward" {
        return None;
    }
    // Read from the body in place, not from a copy of it.
    let next = ForwardRequest::deserialize(&msg.body).ok()?.next?;
    if next != mediator_did {
        return None;
    }
    let b64 = msg.attachments.as_ref()?.first()?.data.base64.as_ref()?;
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(b64).ok()?;
    String::from_utf8(bytes).ok()
}

/// Parse the `next` hop DID from a routing-2.0 forward body.
fn parse_next_did(msg: &Message, session: &Session) -> Result<String, MediatorError> {
    match ForwardRequest::deserialize(&msg.body) {
        Ok(body) => match body.next {
            Some(next_str) => Ok(next_str),
            None => Err(MediatorError::problem(
                error_codes::FORWARD_MISSING_NEXT,
                &session.session_id,
                Some(msg.id.to_string()),
                ProblemReportSorter::Warning,
                ProblemReportScope::Message,
                "protocol.forwarding.next.missing",
                "Forwarding message is missing next field",
                vec![],
                StatusCode::BAD_REQUEST,
            )),
        },
        Err(e) => Err(MediatorError::problem_with_log(
            error_codes::FORWARD_PARSE_ERROR,
            &session.session_id,
            Some(msg.id.to_string()),
            ProblemReportSorter::Warning,
            ProblemReportScope::Message,
            "protocol.forwarding.parse",
            "Failed to parse forwarding message body. Reason: {1}",
            vec![e.to_string()],
            StatusCode::BAD_REQUEST,
            format!("Failed to parse forwarding message body. Reason: {e}"),
        )),
    }
}

/// Decode the first attachment of a forward into its inner DIDComm payload.
///
/// Supports base64 and inline JSON attachments; rejects JWS-signed JSON
/// (verification not yet implemented), linked attachments, and unknown
/// formats. Returns the decoded payload string.
fn decode_first_attachment(
    msg: &Message,
    session: &Session,
    attachments: &[Attachment],
) -> Result<String, MediatorError> {
    let attachment = match attachments.first() {
        Some(a) => a,
        None => {
            return Err(MediatorError::problem(
                error_codes::FORWARD_MISSING_ATTACHMENTS,
                &session.session_id,
                Some(msg.id.to_string()),
                ProblemReportSorter::Warning,
                ProblemReportScope::Message,
                "protocol.forwarding.attachments.missing",
                "Forward message has empty attachments list",
                vec![],
                StatusCode::BAD_REQUEST,
            ));
        }
    };
    let data = if let Some(ref b64) = attachment.data.base64 {
        match BASE64_URL_SAFE_NO_PAD.decode(b64) {
            Ok(data) => match String::from_utf8(data) {
                Ok(data) => data,
                Err(e) => {
                    return Err(MediatorError::problem_with_log(
                        error_codes::ATTACHMENT_DECODE_ERROR,
                        &session.session_id,
                        Some(msg.id.to_string()),
                        ProblemReportSorter::Warning,
                        ProblemReportScope::Message,
                        "protocol.forwarding.attachments.base64",
                        "Failed to decode base64 attachment. Reason: {1}",
                        vec![e.to_string()],
                        StatusCode::BAD_REQUEST,
                        format!("Failed to decode base64 attachment. Reason: {e}"),
                    ));
                }
            },
            Err(e) => {
                return Err(MediatorError::problem_with_log(
                    error_codes::ATTACHMENT_DECODE_ERROR,
                    &session.session_id,
                    Some(msg.id.to_string()),
                    ProblemReportSorter::Warning,
                    ProblemReportScope::Message,
                    "protocol.forwarding.attachments.base64",
                    "Failed to decode base64 attachment. Reason: {1}",
                    vec![e.to_string()],
                    StatusCode::BAD_REQUEST,
                    format!("Failed to decode base64 attachment. Reason: {e}"),
                ));
            }
        }
    } else if let Some(ref json_val) = attachment.data.json {
        if attachment.data.jws.is_some() {
            // JSON-with-JWS attachments would need a full
            // verification path: parse the protected header,
            // resolve the kid via the DID resolver, extract
            // the Ed25519 verification key, then verify before
            // forwarding. Until that lands, we reject rather
            // than forward untrusted signed payloads. Most
            // DIDComm clients use base64-encoded encrypted
            // attachments instead, which don't require this
            // path. Tracked as future work in PR affinidi-tdk-rs#286's
            // follow-up section.
            return Err(MediatorError::problem(
                error_codes::FEATURE_NOT_IMPLEMENTED,
                &session.session_id,
                Some(msg.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "JWS verified attachments are not yet supported by this mediator",
                vec![],
                StatusCode::NOT_IMPLEMENTED,
            ));
        } else {
            match serde_json::to_string(json_val) {
                Ok(data) => data,
                Err(e) => {
                    return Err(MediatorError::problem_with_log(
                        error_codes::INVALID_ATTACHMENT,
                        &session.session_id,
                        Some(msg.id.to_string()),
                        ProblemReportSorter::Warning,
                        ProblemReportScope::Message,
                        "protocol.forwarding.attachments.json.invalid",
                        "Invalid attachment JSON schema. Reason: {1}",
                        vec![e.to_string()],
                        StatusCode::BAD_REQUEST,
                        format!("Invalid attachment JSON schema. Reason: {e}"),
                    ));
                }
            }
        }
    } else if attachment.data.links.is_some() {
        return Err(MediatorError::problem(
            error_codes::FEATURE_NOT_IMPLEMENTED,
            &session.session_id,
            Some(msg.id.to_string()),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "me.not_implemented",
            "Linked attachments are not yet supported by this mediator",
            vec![],
            StatusCode::NOT_IMPLEMENTED,
        ));
    } else {
        return Err(MediatorError::problem(
            error_codes::INVALID_ATTACHMENT,
            &session.session_id,
            Some(msg.id.to_string()),
            ProblemReportSorter::Warning,
            ProblemReportScope::Message,
            "protocol.forwarding.attachments.unknown",
            "Attachment data format is not supported",
            vec![],
            StatusCode::BAD_REQUEST,
        ));
    };
    Ok(data)
}

/// Deliver an accepted forward to its next hop: live-stream it (ephemeral),
/// enqueue it for a remote mediator (re-wrapping it in `Rewrap` relay mode),
/// or store it locally. Also reads the inner envelope to enforce a local
/// recipient's anonymous-message policy before routing.
#[allow(clippy::too_many_arguments)]
async fn deliver_forward(
    state: &SharedData,
    session: &Session,
    msg: &Message,
    next: &str,
    next_did_hash: &str,
    next_acls: Option<&MediatorACLSet>,
    sender_of_record: &str,
    sender_has_account: bool,
    data: &str,
    delay_milli: i64,
    expires_at: u64,
    ephemeral: bool,
    remote_endpoint: Option<RemoteHop>,
) -> Result<(), MediatorError> {
    debug_assert!(
        remote_endpoint.is_none() == next_acls.is_some(),
        "a local next hop has ACLs here, a remote one does not"
    );
    // A remote recipient's ANON_RECEIVE is checked by its own mediator, so
    // only a local next hop carries ACLs here, and only for one is the
    // attached envelope read: a remote hop's is relayed as it is and read by
    // the mediator it goes to (#198).
    if let Some(next_acls) = next_acls {
        let next_envelope = match MetaEnvelope::new(data, &state.did_resolver).await {
            Ok(envelope) => envelope,
            Err(e) => {
                return Err(MediatorError::problem_with_log(
                    error_codes::MESSAGE_ENVELOPE_READ,
                    &session.session_id,
                    Some(msg.id.to_string()),
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.envelope.read",
                    "Couldn't read forward attached DIDComm envelope: {1}",
                    vec![e.to_string()],
                    StatusCode::BAD_REQUEST,
                    format!("Couldn't read DIDComm envelope: {e}"),
                ));
            }
        };
        if next_envelope.from_did.is_none()
            && authz::require_capability(next_acls, Capability::AnonReceive).is_err()
        {
            return Err(crate::messages::delivery_refused(
                session,
                Some(msg.id.to_string()),
                "recipient is not accepting anonymous messages",
            ));
        }
    }

    debug!(
        "Forwarded message: to={}, ephemeral={}",
        crate::log_events::hash_log(next_did_hash),
        ephemeral
    );

    if ephemeral {
        // Live stream only: an ephemeral message is never stored, so it is
        // accepted only when it is actually handed to a live stream.
        //
        // A recipient with no live stream is answered with its own outcome,
        // not the uniform `delivery.refused`: the recipient has passed every
        // check above, so the sender may send to it, and what it needs to know
        // is that this message was not delivered and is not queued — retrying
        // later, or sending it non-ephemeral, may succeed.
        let Some(stream_uuid) = state
            .database
            .streaming_is_client_live(next_did_hash, false)
            .await
        else {
            return Err(recipient_not_live(session, &msg.id));
        };
        if let Err(e) = state
            .database
            .streaming_publish_message(next_did_hash, &stream_uuid, data, false)
            .await
        {
            return Err(storage_error_with_log(
                session,
                msg,
                &e,
                format!("Couldn't publish an ephemeral message to its live stream: {e}"),
            ));
        }
        debug!("Live streaming message to UUID: {}", stream_uuid);
    } else {
        if let Some(RemoteHop {
            endpoint: endpoint_url,
            relay_to,
        }) = remote_endpoint
        {
            // Remote destination — enqueue to FORWARD_Q for the forwarding processor

            // Hop count for loop detection. Only an authenticated peer
            // mediator's count is trusted, and only as a floor: the sender's
            // own `hop_count` is its to choose, so a sender that set it low
            // would defeat loop detection. See `with_relay_hop_floor`.
            let hop_count = relay_hop_floor();

            if hop_count >= state.config.processors.forwarding.max_hops {
                metrics::counter!(crate::common::metrics::names::FORWARD_LOOP_DETECTED_TOTAL)
                    .increment(1);
                return Err(MediatorError::problem_with_log(
                    error_codes::FORWARD_LOOP_DETECTED,
                    &session.session_id,
                    Some(msg.id.to_string()),
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "protocol.forwarding.loop_detected",
                    "Message exceeded maximum hop count ({1}), possible forwarding loop",
                    vec![state.config.processors.forwarding.max_hops.to_string()],
                    StatusCode::LOOP_DETECTED,
                    format!(
                        "Message exceeded maximum hop count ({}), possible forwarding loop",
                        state.config.processors.forwarding.max_hops
                    ),
                ));
            }

            let now_ms = state.clock.unix_millis();

            // The sender's full DID, for problem reports. Only a sender with an
            // account here has an inbox to receive one.
            let from_did = if sender_has_account && !sender_of_record.is_empty() {
                msg.from.as_deref().unwrap_or("").to_string()
            } else {
                String::new()
            };

            // Blind relay forwards the inner envelope verbatim; rewrap relay
            // re-encrypts it from this mediator to the peer (see
            // `rewrap_for_relay`). Default is blind — no behaviour change.
            let relay_message = match state.config.processors.forwarding.relay_mode {
                RelayMode::Blind => data.to_string(),
                RelayMode::Rewrap => {
                    rewrap_for_relay(state, session, data, &relay_to, hop_count.saturating_add(1))
                        .await?
                }
            };

            let entry = ForwardQueueEntry {
                stream_id: String::new(), // Set by Redis on XADD
                message: relay_message,
                to_did_hash: next_did_hash.to_string(),
                from_did_hash: sender_of_record.to_string(),
                from_did,
                to_did: next.to_string(),
                endpoint_url: endpoint_url.clone(),
                received_at_ms: now_ms,
                delay_milli,
                expires_at,
                retry_count: 0,
                hop_count: hop_count.saturating_add(1),
                not_before_ms: 0,
            };

            state
                .database
                .forward_queue_enqueue(&entry, state.limits().forward_task_queue)
                .await
                .map_err(|e| {
                    MediatorError::problem_with_log(
                        error_codes::FORWARD_ENQUEUE_ERROR,
                        &session.session_id,
                        Some(msg.id.to_string()),
                        ProblemReportSorter::Error,
                        ProblemReportScope::Protocol,
                        "me.res.forwarding.enqueue",
                        "Failed to enqueue message for remote forwarding: {1}",
                        vec![e.to_string()],
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("Failed to enqueue message for remote forwarding: {e}"),
                    )
                })?;

            metrics::counter!(crate::common::metrics::names::MESSAGES_FORWARDED_TOTAL).increment(1);
            state.monitor.queued_for_relay(
                &entry.from_did_hash,
                &entry.to_did_hash,
                &entry.message,
                crate::monitor::Protocol::DidComm,
            );
            info!(
                "FORWARD_ENQUEUED: to={} from={} endpoint={}",
                crate::log_events::hash_log(next_did_hash),
                crate::log_events::hash_log(sender_of_record),
                crate::log_events::sender_text(&endpoint_url)
            );
        } else {
            // Local destination — store as before
            store_forwarded_message(
                state,
                session,
                data,
                Some(sender_of_record),
                next,
                Some(expires_at),
            )
            .await?;
        }
    }

    Ok(())
}

/// Send a message this mediator authored, already packed for `to_did`, to
/// wherever `to_did` collects its mail: its inbox here when this mediator is
/// its mediator, otherwise the mediator its DID document names, through the
/// forwarding processor exactly as a relayed forward is.
///
/// Used for the messages the mediator originates towards a party that may
/// hold no account here — a `messaging/wake/request` answer to a requester on
/// another mediator, a `push/wake` to a push gateway. A recipient this
/// mediator would deliver locally but that has no account is not stored for:
/// a reply never creates an inbox (`messaging/wake/request` "Receiving the
/// request").
///
/// `Ok` means stored locally or accepted by the forwarding queue, never
/// delivered (R1.1).
pub(crate) async fn send_as_mediator(
    state: &SharedData,
    to_did: &str,
    packed: &str,
    expires_at: u64,
) -> Result<(), MediatorError> {
    let to_hash = affinidi_messaging_mediator_common::did_identity::did_hash(to_did);
    let session = Session {
        session_id: "mediator".to_string(),
        ..Default::default()
    };
    match classify_next_hop(state, to_did).await {
        NextHop::Local | NextHop::Unresolved => {
            if !state.database.account_exists(&to_hash).await? {
                debug!(did = %crate::log_events::did_log(to_did), "mediator message not stored: the recipient has no account here");
                return Ok(());
            }
            crate::messages::store::store_system_message(state, packed, &to_hash, expires_at)
                .await
                .map(|_| ())
        }
        NextHop::Remote(RemoteHop { endpoint, relay_to }) => {
            let relay_message = match state.config.processors.forwarding.relay_mode {
                RelayMode::Blind => packed.to_string(),
                RelayMode::Rewrap => {
                    rewrap_for_relay(state, &session, packed, &relay_to, 1).await?
                }
            };
            let entry = ForwardQueueEntry {
                stream_id: String::new(),
                message: relay_message,
                to_did_hash: to_hash,
                from_did_hash: state.config.mediator_did_hash.clone(),
                // No problem reports: the mediator has no inbox of its own
                // that anything reads.
                from_did: String::new(),
                to_did: to_did.to_string(),
                endpoint_url: endpoint,
                received_at_ms: state.clock.unix_millis(),
                delay_milli: 0,
                expires_at,
                retry_count: 0,
                hop_count: 1,
                not_before_ms: 0,
            };
            state
                .database
                .forward_queue_enqueue(&entry, state.limits().forward_task_queue)
                .await?;
            metrics::counter!(crate::common::metrics::names::MESSAGES_FORWARDED_TOTAL).increment(1);
            Ok(())
        }
        NextHop::Unroutable { reason, .. } => Err(MediatorError::InternalError(
            crate::error_codes::FORWARD_ENQUEUE_ERROR,
            "mediator".into(),
            format!(
                "no route to {}: {}",
                affinidi_messaging_mediator_common::did_identity::did_hash(to_did),
                escape_controls(&reason)
            ),
        )),
    }
}

/// Where a forward to a remote next hop is relayed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RemoteHop {
    /// The transport URL the forwarding processor posts to.
    endpoint: String,
    /// The DID that terminates the relay hop: the peer mediator when `next`
    /// names one in its DID document (the single forward), otherwise `next`
    /// itself. `rewrap` mode encrypts its layer to this DID, because the
    /// receiving mediator only peels a layer addressed to itself.
    relay_to: String,
}

/// Where a forward's next hop is delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NextHop {
    /// This mediator holds the next hop's inbox (or external forwarding is
    /// off). Delivered only if the next hop has an account here.
    Local,
    /// Its document could not be looked up. Handled as [`Self::Local`], but a
    /// refusal then always asks to try again later: the failure may clear, and
    /// the answer does not tell who has an account here.
    Unresolved,
    /// Another mediator holds it; relay there.
    Remote(RemoteHop),
    /// No route this mediator can use. Storing the message here would never
    /// reach the recipient, so the forward is refused. `retryable` when the
    /// cause is a failure to resolve the mediator the next hop names, which
    /// may clear.
    Unroutable { reason: String, retryable: bool },
}

/// Classify a forward's next hop by resolving its DID document (and, one hop
/// further, a mediator it names). Only when external forwarding is enabled;
/// otherwise every next hop is local.
async fn classify_next_hop(state: &SharedData, next: &str) -> NextHop {
    if !state.config.processors.forwarding.external_forwarding {
        return NextHop::Local;
    }
    match crate::lookups::document(&state.did_resolver, next).await {
        Ok((doc, _)) => {
            let hop = service_endpoint_for_remote(state, next, &doc).await;
            match &hop {
                NextHop::Remote(remote) => debug!(
                    next = ?next,
                    endpoint = ?remote.endpoint,
                    relay_to = ?remote.relay_to,
                    "Next hop is remote"
                ),
                NextHop::Local => debug!(next = ?next, "Next hop is local to this mediator"),
                NextHop::Unresolved | NextHop::Unroutable { .. } => {}
            }
            hop
        }
        // Delivered only to an account here: a resolver outage does not stop
        // local delivery.
        Err(e) => {
            let next_hash = affinidi_messaging_mediator_common::did_identity::did_hash(next);
            // The error can echo the unauthenticated `next`: hash it out, then cut
            // it and escape its control characters.
            warn!(
                next_hash = %next_hash,
                error = %sanitize(&affinidi_messaging_mediator_common::log_pseudonym::redact_did_in(&e, next)),
                "Next hop couldn't be resolved; delivering only to a local account"
            );
            NextHop::Unresolved
        }
    }
}

/// The refusal for a [`NextHop::Unroutable`] next hop. A resolution failure
/// may clear, so it is reported as retryable; anything else gets the uniform
/// `delivery_refused`.
fn unroutable(session: &Session, msg: &Message, reason: &str, retryable: bool) -> MediatorError {
    if retryable {
        warn!(
            session = %session.session_id,
            reason = %sanitize(reason),
            "forward refused: the next hop or its mediator could not be resolved"
        );
        MediatorError::problem(
            error_codes::DID_RESOLVE_ERROR,
            &session.session_id,
            Some(msg.id.to_string()),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "did.resolve",
            "The forward's next hop couldn't be routed; try again later",
            vec![],
            StatusCode::SERVICE_UNAVAILABLE,
        )
    } else {
        crate::messages::delivery_refused(session, Some(msg.id.to_string()), reason)
    }
}

/// The recipient checks for a next hop whose inbox is on this mediator: an
/// account, `RECEIVE_FORWARDED`, its access list, its receive-queue limit and
/// the sender's share of a busy queue.
/// `from_queued` is what the sender has queued for it already, if read.
/// Returns its ACLs, which `deliver_forward` still needs for the
/// `ANON_RECEIVE` check.
#[allow(clippy::too_many_arguments)]
async fn check_local_next_hop(
    state: &SharedData,
    session: &Session,
    msg: &Message,
    next_did_hash: &str,
    from_account: &Account,
    from_queued: Option<u32>,
    attachment_count: usize,
    ephemeral: bool,
) -> Result<MediatorACLSet, MediatorError> {
    let next_account = resolve_next_account(state, session, msg, next_did_hash).await?;

    let next_acls = MediatorACLSet::from_u64(next_account.acls);
    if authz::require_capability(&next_acls, Capability::ReceiveForwarded).is_err() {
        return Err(crate::messages::delivery_refused(
            session,
            Some(msg.id.to_string()),
            "recipient is not accepting forwarded messages",
        ));
    }

    if authz::check_access_list(
        state.database.as_ref(),
        next_did_hash,
        Some(&from_account.did_hash),
    )
    .await
    .is_err()
    {
        return Err(crate::messages::delivery_refused(
            session,
            Some(msg.id.to_string()),
            "delivery blocked by the recipient's access list",
        ));
    }

    validate_recipient_queue_limit(
        Some(msg.id.as_str()),
        &next_account,
        next_did_hash,
        attachment_count,
        ephemeral,
        state,
        session,
    )?;
    validate_busy_queue_limit(
        Some(msg.id.as_str()),
        &from_account.did_hash,
        from_queued,
        &next_account,
        next_did_hash,
        attachment_count,
        state,
        session,
    )?;

    Ok(next_acls)
}

/// The one recipient check a remote next hop still gets here: if it already
/// holds an account on this mediator **with access-list entries**, that list
/// is a policy someone set and is honoured. That covers a local account whose
/// DID document this mediator fails to recognise as its own (a hostname
/// missing from `server.local_endpoints`), which would otherwise skip its
/// owner's list.
///
/// An account with an empty list is not consulted: it is the placeholder an
/// earlier version registered from `global_acl_default`, and under
/// `MODE_EXPLICIT_ALLOW` it would refuse every sender. No account is created.
async fn check_remote_next_hop(
    state: &SharedData,
    session: &Session,
    msg: &Message,
    next_did_hash: &str,
    from_account: &Account,
) -> Result<(), MediatorError> {
    let account = state
        .database
        .account_get(next_did_hash)
        .await
        .map_err(|e| {
            if e.is_storage_cap() {
                return e;
            }
            storage_error(session, msg, &e)
        })?;
    let has_list = account.is_some_and(|a| a.access_list_count > 0);
    if has_list
        && authz::check_access_list(
            state.database.as_ref(),
            next_did_hash,
            Some(&from_account.did_hash),
        )
        .await
        .is_err()
    {
        return Err(crate::messages::delivery_refused(
            session,
            Some(msg.id.to_string()),
            "delivery blocked by the access list the next hop holds on this mediator",
        ));
    }
    Ok(())
}

/// Fetch the next-hop account. A next hop with no account is refused: a
/// forward never creates one, since only authentication (or an admin) admits
/// a DID to this mediator. Returns a storage problem report on backend
/// failure.
async fn resolve_next_account(
    state: &SharedData,
    session: &Session,
    msg: &Message,
    next_did_hash: &str,
) -> Result<Account, MediatorError> {
    match state.database.account_get(next_did_hash).await {
        Ok(Some(next_account)) => Ok(next_account),
        Ok(None) => Err(crate::messages::delivery_refused(
            session,
            Some(msg.id.to_string()),
            "next hop has no account on this mediator",
        )),
        Err(e) => Err(storage_error(session, msg, &e)),
    }
}

/// Who a forward is from.
struct ForwardSender {
    /// What the sender checks run against: `SEND_FORWARDED`, the recipient's
    /// access list and the queue limits.
    account: Account,
    /// Whether the sender holds an account here. A sender without one is
    /// still counted per relationship (`limits.queue.peer`) — counters alone
    /// do not make an account in any store — but it has no inbox here for a
    /// relay failure report.
    registered: bool,
}

/// Resolve the account a forward is *from*: the DID that signed or authcrypted
/// it, or — for an anonymous forward — a synthetic account carrying the
/// global default ACL. A signing sender with no account here is checked
/// against [`relay_sender_acls`] and no account is created for it. Enforces the
/// `SEND_FORWARDED` capability on the resolved sender.
///
/// The plaintext `from` is never used on its own: it is accepted only when it
/// names that same authenticated DID.
async fn resolve_forward_sender(
    state: &SharedData,
    session: &Session,
    msg: &Message,
    metadata: &UnpackMetadata,
) -> Result<ForwardSender, MediatorError> {
    let sender = crate::messages::authenticated_sender(msg, metadata).map_err(|reason| {
        MediatorError::problem_with_log(
            error_codes::SENDER_MISMATCH,
            &session.session_id,
            Some(msg.id.to_string()),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "authorization.sender.mismatch",
            "Message sender is not the authenticated sender: {1}",
            vec![reason.to_string()],
            StatusCode::FORBIDDEN,
            format!(
                "Message sender is not the authenticated sender: {}",
                reason.log_text()
            ),
        )
    })?;
    if let Some(from) = &sender {
        let from_hash = affinidi_messaging_mediator_common::did_identity::did_hash(from.as_str());
        let (from_account, registered) = match state.database.account_get(&from_hash).await {
            Ok(Some(from_account)) => (from_account, true),
            // A sender this mediator has not admitted. It is not registered
            // here: an account is created only by authentication (subject to
            // `mediator_acl_mode`) or by an admin.
            Ok(None) => (
                Account {
                    did_hash: from_hash,
                    acls: relay_sender_acls(&state.config.security.global_acl_default).to_u64(),
                    ..Default::default()
                },
                false,
            ),
            Err(e) => {
                return Err(storage_error(session, msg, &e));
            }
        };
        let from_acls = MediatorACLSet::from_u64(from_account.acls);

        if authz::require_capability(&from_acls, Capability::SendForwarded).is_err() {
            return Err(MediatorError::problem(
                error_codes::FORWARD_SENDER_DENIED,
                &session.session_id,
                Some(msg.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authorization.send_forwarded",
                "Sender isn't allowed to send forwarded messages",
                vec![],
                StatusCode::FORBIDDEN,
            ));
        }

        Ok(ForwardSender {
            account: from_account,
            registered,
        })
    } else if authz::require_capability(&session.acls, Capability::SendForwarded).is_err() {
        Err(MediatorError::problem(
            error_codes::FORWARD_SENDER_DENIED,
            &session.session_id,
            Some(msg.id.to_string()),
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "authorization.send_forwarded",
            "Sender isn't allowed to send forwarded messages",
            vec![],
            StatusCode::FORBIDDEN,
        ))
    } else {
        Ok(ForwardSender {
            account: Account {
                acls: state.config.security.global_acl_default.to_u64(),
                ..Default::default()
            },
            // Anonymous: stored under no sender, exactly as before.
            registered: true,
        })
    }
}

/// Whether the sender of a forward may send it to `next_did_hash` now: its own
/// right to, and its share of the queues. Returns who it is and what it has
/// queued for that recipient already, if read.
async fn check_sender(
    state: &SharedData,
    session: &Session,
    msg: &Message,
    metadata: &UnpackMetadata,
    next_did_hash: &str,
    ephemeral: bool,
) -> Result<(ForwardSender, Option<u32>), MediatorError> {
    if !crate::mux::connection::may_still_send(state, session).await {
        return Err(crate::messages::delivery_refused(
            session,
            Some(msg.id.to_string()),
            "the mux member may no longer send on this connection",
        ));
    }
    let sender = resolve_forward_sender(state, session, msg, metadata).await?;

    // Queue + attachment limits. Per-relationship first: when a sender is
    // genuinely flooding one peer, both this and the coarse sender total would
    // fire, and `limits.queue.peer` is the one that tells the operator which
    // relationship is at fault. A forward carries one attachment.
    let queued = validate_peer_queue_limit(
        Some(msg.id.as_str()),
        &sender.account.did_hash,
        next_did_hash,
        1,
        ephemeral,
        state,
        session,
    )
    .await?;
    validate_sender_queue_limit(
        Some(msg.id.as_str()),
        &sender.account,
        1,
        ephemeral,
        state,
        session,
    )?;
    Ok((sender, queued))
}

/// Process a forward message: run the checks and, if it is accepted, deliver
/// it to a local recipient or place it on the forwarding queue for a remote one.
pub(crate) async fn process(
    msg: &Message,
    metadata: &UnpackMetadata,
    state: &SharedData,
    session: &Session,
) -> Result<ProcessMessageResponse, MediatorError> {
    let _span = span!(
        tracing::Level::DEBUG,
        "routing",
        session_id = session.session_id.as_str()
    );
    async move {
        let ephemeral = if let Some(ephemeral) = msg.extra.get("ephemeral") {
            match ephemeral.as_bool() {
                Some(true) => true,
                Some(false) => false,
                None => {
                    // Handle this slightly differently so that the sender gets a notification regardless that they have an incorrect header set
                    let error = generate_error_response(state, session, &msg.id, ProblemReport::new(
                        ProblemReportSorter::Warning,
                        ProblemReportScope::Message,
                        "message.header.ephemeral.invalid".into(),
                        "Ephemeral header isn't a JSON bool value. Defaults to false and still sends message".into(),
                        vec![],
                        None,
                    ), true)?;

                    store_message(state, session, &error, metadata).await?;
                    false
                }
            }
        } else {
            false
        };

        let next = parse_next_did(msg, session)?;
        let next_did_hash = affinidi_messaging_mediator_common::did_identity::did_hash(&next);
        crate::lookups::for_recipient(&session.did_hash, &next_did_hash).await;

        // Borrowed, not copied: the attachment is the bulk of a forward.
        let attachments: &[Attachment] = if let Some(attachments) = msg.attachments.as_deref().filter(|a| !a.is_empty()) {
            attachments
        } else {
            return Err(MediatorError::problem(
                error_codes::FORWARD_MISSING_ATTACHMENTS,
                &session.session_id,
                Some(msg.id.to_string()),
                ProblemReportSorter::Warning,
                ProblemReportScope::Message,
                "protocol.forwarding.attachments.missing",
                "There were no attachments for this forward message",
                vec![],
                StatusCode::BAD_REQUEST,
            ));
        };
        // A forward carries exactly one attachment: the message for `next`.
        // Only that one would be delivered, so a forward with more is refused
        // rather than answered `Forwarded` with the rest silently dropped.
        // Checked before the queue gates, which charge per attachment.
        if attachments.len() != 1 {
            return Err(MediatorError::problem_with_log(
                error_codes::TOO_MANY_ATTACHMENTS,
                &session.session_id,
                Some(msg.id.to_string()),
                ProblemReportSorter::Warning,
                ProblemReportScope::Message,
                "protocol.forwarding.attachments.too_many",
                "A forward carries exactly one attachment; this one has {1}",
                vec![attachments.len().to_string()],
                StatusCode::BAD_REQUEST,
                format!(
                    "A forward carries exactly one attachment; this one has {}",
                    attachments.len()
                ),
            ));
        }
        let attachments_bytes = attachments
            .iter()
            .map(|a| a.byte_count.unwrap_or(0))
            .sum::<u64>();
        debug!(
            "Attachments: count({}) bytes({})",
            attachments.len(),
            attachments_bytes
        );

        // ****************************************************
        // Determine who the from did is. An anonymous forward has no sender
        // account: it runs under a synthetic account with an empty DID hash
        // and the configured default ACLs (`resolve_forward_sender`).

        let (sender, from_queued) =
            check_sender(state, session, msg, metadata, &next_did_hash, ephemeral).await?;
        let from_account = sender.account;
        let sender_has_account = sender.registered;

        if !ephemeral
            && with_storage_timeout(
                state.storage_timeout(),
                "forward_queue_len",
                &session.session_id,
                state.database.forward_queue_len(),
            )
            .await?
                >= state.limits().forward_task_queue
        {
            warn!(
                "Forward task queue is full, limit is {}",
                state.limits().forward_task_queue
            );
            return Err(MediatorError::problem(
                error_codes::FORWARD_QUEUE_FULL,
                &session.session_id,
                Some(msg.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.res.forwarding.queue.limit",
                "Mediator forwarding queue is at max limit, try again later",
                vec![
                    attachments.len().to_string(),
                    state.limits().attachments_max_count.to_string(),
                ],
                StatusCode::SERVICE_UNAVAILABLE,
            ));
        }

        // A delay, when given, is a whole number of milliseconds from 0 to the
        // configured limit. Anything else — negative, fractional, a string, past
        // the limit — is refused rather than read as 0 or as its magnitude.
        let delay_limit_ms =
            i64::try_from(state.config.processors.forwarding.future_time_limit)
                .unwrap_or(i64::MAX)
                .saturating_mul(1000);
        let delay_milli = parse_delay_milli(msg.extra.get("delay_milli"), delay_limit_ms)
            .map_err(|()| {
                warn!("Forward delay_milli is not a whole number in 0..={delay_limit_ms}");
                MediatorError::problem_with_log(
                    error_codes::FORWARD_INVALID_DELAY,
                    &session.session_id,
                    Some(msg.id.to_string()),
                    ProblemReportSorter::Warning,
                    ProblemReportScope::Message,
                    "protocol.forwarding.delay_milli",
                    "Forward delay_milli field isn't valid. It must be a whole number from 0 to {1}",
                    vec![delay_limit_ms.to_string()],
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Forward delay_milli field isn't valid. It must be a whole number from 0 to {delay_limit_ms}"
                    ),
                )
            })?;

        // ****************************************************
        // Local or remote next hop? This resolves `next` (and possibly its
        // mediator) over the network, so it runs only once every cheap check
        // above has passed.
        let late = crate::lookups::late();
        let next_hop = if ephemeral {
            NextHop::Local
        } else {
            classify_next_hop(state, &next).await
        };
        // The sender may have been blocked, or have filled a queue, while the
        // message waited.
        let from_queued = if crate::lookups::waited() {
            check_sender(state, session, msg, metadata, &next_did_hash, ephemeral)
                .await?
                .1
        } else {
            from_queued
        };
        let unresolved = next_hop == NextHop::Unresolved;
        let late = unresolved && crate::lookups::late() > late;
        let refused = |e: MediatorError| {
            if unresolved {
                unroutable(session, msg, &e.log_text().to_string(), true)
            } else {
                e
            }
        };
        let remote_endpoint = match next_hop {
            NextHop::Local | NextHop::Unresolved => None,
            NextHop::Remote(hop) => Some(hop),
            NextHop::Unroutable { reason, retryable } => {
                return Err(unroutable(session, msg, &reason, retryable));
            }
        };

        // ****************************************************
        // Recipient checks. A local next hop is checked here. A remote one is
        // checked by the mediator that holds its inbox: this mediator has no
        // real policy for it, only what `global_acl_default` would invent, so
        // it registers no account for it and applies no recipient ACL
        // (`crates/affinidi-messaging-mediator/docs/multi-mediator.md` §6).
        let next_acls = match &remote_endpoint {
            None => Some(
                check_local_next_hop(
                    state,
                    session,
                    msg,
                    &next_did_hash,
                    &from_account,
                    from_queued,
                    attachments.len(),
                    ephemeral,
                )
                .await
                .map_err(refused)?,
            ),
            Some(_) => {
                check_remote_next_hop(state, session, msg, &next_did_hash, &from_account).await?;
                None
            }
        };

        // The forward is accepted: decode its attachment for the queue.

        let data = decode_first_attachment(msg, session, attachments)?;

        // A local recipient that requires post-quantum protection takes the
        // relayed message only when it is protected by a hybrid KEM, judged from
        // its protected header without decrypting it (`messaging/account/update`
        // 0.3). The forward addressed to this mediator is not what counts.
        if remote_endpoint.is_none() {
            let require_pq = state.database.account_require_pq(&next_did_hash).await?;
            crate::messages::delivery_gate::pq_refusal(
                require_pq,
                session,
                crate::monitor::classify_frame(data.as_bytes(), crate::monitor::Protocol::DidComm),
                Some(msg.id.to_string()),
            )
            .map_err(refused)?;
        }

        let expires_at = if let Some(expires_at) = msg.expires_time {
            let now = state.clock.unix_secs();

            if expires_at > now + state.limits().message_expiry_seconds {
                now + state.limits().message_expiry_seconds
            } else {
                expires_at
            }
        } else {
            state.clock.unix_secs() + state.limits().message_expiry_seconds
        };

        // Its document may still say that another mediator holds its inbox, so
        // a relayed message is not stored here before that had time to come.
        if late && !state.lookups.is_missing(&next) {
            let message = format!("{} {next_did_hash} {}", from_account.did_hash, msg.id);
            let key = format!("held:{}", sha256::digest(message));
            let now = state.clock.unix_secs();
            if !crate::lookups::held_long_enough(&*state.database, &key, now).await? {
                let reason = "the next hop's document is not at hand yet";
                return Err(unroutable(session, msg, reason, true));
            }
            state.lookups.is_now_missing(&next);
        }

        deliver_forward(
            state,
            session,
            msg,
            &next,
            &next_did_hash,
            next_acls.as_ref(),
            &from_account.did_hash,
            sender_has_account,
            &data,
            delay_milli,
            expires_at,
            ephemeral,
            remote_endpoint,
        )
        .await
        .map_err(refused)?;

        Ok(ProcessMessageResponse::Forwarded)
    }
    .instrument(_span)
    .await
}

/// One `DIDCommMessaging` service endpoint, classified without any I/O.
#[derive(Debug, PartialEq, Eq)]
enum EndpointHop {
    /// This mediator delivers for that DID — store the forward locally.
    Local,
    /// A remote mediator, reachable at this URL — enqueue to `FORWARD_Q`.
    Remote(String),
    /// A URL the forwarding egress policy refuses (an internal address, a
    /// special-use name, plaintext, control characters in it): `(url, why)`.
    /// Refused before queueing.
    NotPermitted(String, String),
    /// The endpoint names a mediator by **DID** rather than by URL. That
    /// mediator's own document carries the transport URL, one resolve away.
    Indirect(String),
}

/// Classify a single `DIDCommMessaging` endpoint URI.
///
/// `None` for a URI shape this mediator has no rule for — neither a DID nor an
/// HTTP-family URL.
fn classify_endpoint(
    uri: &str,
    mediator_did: &str,
    self_authorities: &std::collections::HashSet<(String, u16)>,
    egress: &EgressPolicy,
) -> Option<EndpointHop> {
    // Strip surrounding quotes if present (from JSON serialization)
    let uri = uri.trim_matches('"');

    // Points at this mediator's own DID — the ordinary local-account case.
    if uri == mediator_did {
        return Some(EndpointHop::Local);
    }

    // An HTTP(S)/WS(S) URL: decide local-vs-remote by comparing its authority
    // against the mediator's known self-authorities. URLs that point back at
    // this instance (different hostname, same address; or a public alias
    // declared via `local_endpoints`) are collapsed to local delivery instead
    // of being relayed through FORWARD_Q to themselves.
    if uri.starts_with("http://")
        || uri.starts_with("https://")
        || uri.starts_with("ws://")
        || uri.starts_with("wss://")
    {
        if uri_points_at_self(uri, self_authorities) {
            debug!(
                "Service endpoint {:?} resolves to a self-authority — treating as local",
                uri
            );
            return Some(EndpointHop::Local);
        }
        return Some(match vet_forward_endpoint(egress, uri) {
            Ok(()) => EndpointHop::Remote(uri.to_string()),
            Err(e) => EndpointHop::NotPermitted(uri.to_string(), e.to_string()),
        });
    }

    // A DID naming another mediator. This is the shape the VTI stack publishes
    // — `#didcomm`'s `serviceEndpoint` carries the *mediator's DID*, and the
    // transport URL lives in that mediator's own document — so it has to be
    // followed. Before this arm existed it fell through to "no remote endpoint
    // found", and every cross-mediator forward in that convention was stored
    // locally under a DID that would never connect here, while the sender's
    // mediator answered 200.
    if uri.starts_with("did:") {
        return Some(EndpointHop::Indirect(uri.to_string()));
    }

    None
}

/// Every `DIDCommMessaging` endpoint URI in `doc`, in document order.
pub(crate) fn didcomm_endpoints(doc: &Document) -> Vec<String> {
    doc.service
        .iter()
        .filter(|service| service.type_.contains(&"DIDCommMessaging".to_string()))
        .flat_map(|service| service.service_endpoint.get_uris())
        .collect()
}

/// A relay is refused when its endpoint, the DID it is relayed to, or the
/// next hop itself is on `processors.forwarding.blocked_forwarding`: this
/// mediator's own DID and published endpoints (a forward that would come back
/// here), plus the operator's `blocked_forwarding_dids` and their endpoints.
fn refuse_blocked(state: &SharedData, next: &str, hop: RemoteHop) -> NextHop {
    if blocked_relay(&state.config.processors.forwarding, next, &hop) {
        let next_hash = affinidi_messaging_mediator_common::did_identity::did_hash(next);
        // `relay_to` is the next hop itself when it publishes its own endpoint.
        let relay_to = if hop.relay_to == next {
            &next_hash
        } else {
            &hop.relay_to
        };
        return NextHop::Unroutable {
            reason: format!(
                "next hop ({next_hash}) relays via ({relay_to}) at ({}), which is on this \
                 mediator's forwarding block list",
                hop.endpoint
            ),
            retryable: false,
        };
    }
    NextHop::Remote(hop)
}

/// A next hop whose endpoint the forwarding egress policy refuses. Final: the
/// processor would refuse the same URL, so nothing is queued.
fn not_permitted(next: &str, url: &str, why: &str) -> NextHop {
    let next_hash = affinidi_messaging_mediator_common::did_identity::did_hash(next);
    NextHop::Unroutable {
        reason: format!(
            "next hop ({next_hash}) relays to ({url}), which this mediator does not forward to: {why}"
        ),
        retryable: false,
    }
}

/// Each of the endpoint, relay DID and next hop is compared in its
/// [`canonical_relay_target`](crate::common::relay_target::canonical_relay_target)
/// form, so another spelling of a listed DID or URL is still refused.
fn blocked_relay(
    blocked: &(impl crate::common::relay_target::BlockList + ?Sized),
    next: &str,
    hop: &RemoteHop,
) -> bool {
    crate::common::relay_target::relay_target_blocked(
        blocked,
        [hop.endpoint.as_str(), hop.relay_to.as_str(), next],
    )
}

/// Decide whether a forward's next hop is served by this mediator or a remote
/// one, and — when remote — the URL to relay it to.
///
/// Returns [`NextHop::Remote`] if the next hop should be forwarded to a remote
/// mediator, [`NextHop::Local`] if it is local to this mediator, and
/// [`NextHop::Unroutable`] if it names a mediator this one cannot reach.
///
/// A `DIDCommMessaging` endpoint names its mediator one of two ways:
///
/// - **By URL** — relayed there directly, unless the authority is one of ours
///   (`state.self_authorities`: the bind address plus any operator-declared
///   `local_endpoints`), which makes it local.
/// - **By DID** — the shape the VTI stack publishes. Resolved one hop, and the
///   endpoints of *that* document classified the same way.
///
/// Only one hop of indirection is followed: a mediator's own document is
/// expected to publish a URL, and chasing further would let a chain of
/// documents steer this mediator's relay.
///
/// Anything left over is refused rather than stored: a next hop that
/// publishes a DIDComm service we could not turn into a URL is almost
/// certainly not ours, and storing it locally means it is never delivered to
/// anyone.
async fn service_endpoint_for_remote(
    state: &SharedData,
    next: &str,
    next_doc: &Document,
) -> NextHop {
    // Reasons are logged, never sent: name the next hop by its hash.
    let next_hash = affinidi_messaging_mediator_common::did_identity::did_hash(next);
    let endpoints = didcomm_endpoints(next_doc);
    if endpoints.is_empty() {
        // No DIDComm service published at all — local. A local account is
        // under no obligation to publish one.
        return NextHop::Local;
    }

    let egress = state.config.processors.forwarding.egress_policy();
    let mut peer_mediator: Option<String> = None;
    for uri in &endpoints {
        match classify_endpoint(
            uri,
            &state.config.mediator_did,
            &state.self_authorities,
            &egress,
        ) {
            Some(EndpointHop::Local) => return NextHop::Local,
            Some(EndpointHop::Remote(url)) => {
                return refuse_blocked(
                    state,
                    next,
                    RemoteHop {
                        endpoint: url,
                        relay_to: next.to_string(),
                    },
                );
            }
            Some(EndpointHop::NotPermitted(url, why)) => return not_permitted(next, &url, &why),
            // Remembered, but the scan continues: a later entry naming this
            // mediator directly still wins.
            Some(EndpointHop::Indirect(did)) if peer_mediator.is_none() => {
                peer_mediator = Some(did);
            }
            Some(EndpointHop::Indirect(_)) | None => {}
        }
    }

    let Some(peer_mediator) = peer_mediator else {
        return NextHop::Unroutable {
            reason: format!(
                "next hop ({next_hash}) publishes a DIDCommMessaging service this mediator can't \
                 turn into an endpoint ({endpoints:?})"
            ),
            retryable: false,
        };
    };

    // One hop: the peer mediator's own document carries the transport URL.
    let peer_doc = match crate::lookups::document(&state.did_resolver, &peer_mediator).await {
        Ok((doc, _)) => doc,
        Err(e) => {
            return NextHop::Unroutable {
                reason: format!(
                    "next hop ({next_hash}) is mediated by ({peer_mediator}), which couldn't be \
                     resolved: {e}"
                ),
                retryable: true,
            };
        }
    };

    for uri in didcomm_endpoints(&peer_doc) {
        match classify_endpoint(
            &uri,
            &state.config.mediator_did,
            &state.self_authorities,
            &egress,
        ) {
            // The peer mediator is this mediator under another name.
            Some(EndpointHop::Local) => return NextHop::Local,
            Some(EndpointHop::Remote(url)) => {
                return refuse_blocked(
                    state,
                    next,
                    RemoteHop {
                        endpoint: url,
                        relay_to: peer_mediator,
                    },
                );
            }
            Some(EndpointHop::NotPermitted(url, why)) => return not_permitted(next, &url, &why),
            // A second hop of indirection is deliberately not chased.
            Some(EndpointHop::Indirect(_)) | None => {}
        }
    }

    NextHop::Unroutable {
        reason: format!(
            "next hop ({next_hash}) is mediated by ({peer_mediator}), whose document publishes no \
             DIDComm endpoint URL"
        ),
        retryable: false,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        EndpointHop, RemoteHop, blocked_relay, classify_endpoint, didcomm_endpoints,
        layer_hop_count, parse_delay_milli, parse_next_did, recipient_not_live, relay_hop_floor,
        relay_sender_acls, rewrap_inner_attachment, uri_points_at_self, with_relay_hop_floor,
    };
    use crate::common::session::Session;
    use crate::server::{compute_self_authorities_from, normalize_host};
    use affinidi_did_common::Document;
    use affinidi_messaging_didcomm::message::{Attachment, Message};
    use affinidi_messaging_sdk::protocols::mediator::acls::MediatorACLSet;
    use base64::prelude::*;
    use std::collections::HashSet;

    fn forward_to(next: &str, attachment_bytes: &[u8]) -> Message {
        let att = Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(attachment_bytes)).finalize();
        Message::build(
            "id-1".to_string(),
            "https://didcomm.org/routing/2.0/forward".to_string(),
            serde_json::json!({ "next": next }),
        )
        .attachment(att)
        .finalize()
    }

    /// A forwarded hybrid post-quantum envelope keeps its per-recipient
    /// `pq_kid` and `ek` through the relay: the recipient cannot open it
    /// without them. Base64 attachments are byte-exact; inline JSON ones are
    /// re-serialized from a `Value`, which keeps every member.
    #[test]
    fn forwarded_hybrid_envelope_keeps_its_pq_members() {
        let inner = serde_json::json!({
            "protected": "eyJhbGciOiJFQ0RILUVTK01MS0VNNzY4K0EyNTZLVyJ9",
            "recipients": [{
                "header": { "kid": "did:example:bob#key-1", "pq_kid": "did:example:bob#key-pq", "ek": "AAAA" },
                "encrypted_key": "BBBB"
            }],
            "iv": "CCCC", "ciphertext": "DDDD", "tag": "EEEE"
        });
        let inner_str = inner.to_string();

        let b64 = forward_to("did:example:bob", inner_str.as_bytes());
        let out = super::decode_first_attachment(
            &b64,
            &Session::default(),
            b64.attachments.as_deref().unwrap(),
        )
        .unwrap();
        assert_eq!(out, inner_str);

        let json_att = Message::build(
            "id-2".to_string(),
            "https://didcomm.org/routing/2.0/forward".to_string(),
            serde_json::json!({ "next": "did:example:bob" }),
        )
        .attachment(Attachment::json(inner.clone()).finalize())
        .finalize();
        let out = super::decode_first_attachment(
            &json_att,
            &Session::default(),
            json_att.attachments.as_deref().unwrap(),
        )
        .unwrap();
        let out: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(out, inner);
    }

    #[test]
    fn rewrap_inner_attachment_peels_forward_to_self() {
        let msg = forward_to("did:peer:this_mediator", b"INNER-ENVELOPE");
        let inner = rewrap_inner_attachment("did:peer:this_mediator", &msg);
        assert_eq!(inner.as_deref(), Some("INNER-ENVELOPE"));
    }

    #[test]
    fn rewrap_inner_attachment_ignores_forward_to_other_next() {
        // An ordinary forward bound for a different next hop must NOT be peeled.
        let msg = forward_to("did:peer:some_recipient", b"INNER");
        assert!(rewrap_inner_attachment("did:peer:this_mediator", &msg).is_none());
    }

    #[test]
    fn rewrap_inner_attachment_ignores_non_forward() {
        let msg = Message::build(
            "id-2".to_string(),
            "https://didcomm.org/basicmessage/2.0/message".to_string(),
            serde_json::json!({ "content": "hi" }),
        )
        .finalize();
        assert!(rewrap_inner_attachment("did:peer:this_mediator", &msg).is_none());
    }

    #[test]
    fn parse_next_did_extracts_next() {
        let msg = forward_to("did:peer:bob", b"x");
        assert_eq!(
            parse_next_did(&msg, &Session::default()).unwrap(),
            "did:peer:bob"
        );
    }

    #[test]
    fn parse_next_did_rejects_missing_or_unparseable_next() {
        // Body present but no `next` field.
        let no_next = Message::build(
            "id".to_string(),
            "https://didcomm.org/routing/2.0/forward".to_string(),
            serde_json::json!({}),
        )
        .finalize();
        assert!(parse_next_did(&no_next, &Session::default()).is_err());

        // Body that doesn't deserialize into a forward request at all.
        let garbage = Message::build(
            "id".to_string(),
            "https://didcomm.org/routing/2.0/forward".to_string(),
            serde_json::json!({ "next": 12345 }),
        )
        .finalize();
        assert!(parse_next_did(&garbage, &Session::default()).is_err());
    }

    #[test]
    fn relay_sender_acls_grant_only_send_forwarded_on_a_relay() {
        // Relay deployment (global default grants SEND_FORWARDED, e.g. ALLOW_ALL):
        // a sender with no account is checked against SEND_FORWARDED and nothing else — not
        // the LOCAL / RECEIVE / invite / self-manage bits ALLOW_ALL would carry.
        let global = MediatorACLSet::from_string_ruleset("ALLOW_ALL").unwrap();
        let acls = relay_sender_acls(&global);
        assert!(
            acls.get_send_forwarded().0,
            "relay sender needs SEND_FORWARDED"
        );
        assert!(!acls.get_local());
        assert!(!acls.get_send_messages().0);
        assert!(!acls.get_receive_messages().0);
        assert!(!acls.get_receive_forwarded().0);
        assert!(!acls.get_create_invites().0);
        assert!(!acls.get_self_manage_list());
        assert!(!acls.get_blocked());
    }

    #[test]
    fn relay_sender_acls_deny_send_forwarded_on_a_non_relay() {
        // Non-relay mediator (shipped secure default lacks SEND_FORWARDED): the
        // sender with no account must NOT gain relay capability, so the forward
        // gate keeps rejecting it exactly as before this change.
        let global =
            MediatorACLSet::from_string_ruleset("DENY_ALL,LOCAL,SEND_MESSAGES,RECEIVE_MESSAGES")
                .unwrap();
        let acls = relay_sender_acls(&global);
        assert!(
            !acls.get_send_forwarded().0,
            "non-relay must not grant SEND_FORWARDED"
        );
        assert!(
            !acls.get_local(),
            "must not inherit LOCAL from the global default"
        );
        assert!(
            !acls.get_send_messages().0,
            "must not inherit SEND_MESSAGES"
        );
    }

    /// Build an authorities set the same way `compute_self_authorities`
    /// does — normalizing each host — so tests stay consistent with the
    /// production insertion path. Tests that want to assert the
    /// normalization itself should use `compute_self_authorities_from`.
    fn authorities(entries: &[(&str, u16)]) -> HashSet<(String, u16)> {
        entries
            .iter()
            .map(|(host, port)| (normalize_host(host), *port))
            .collect()
    }

    #[test]
    fn http_url_matches_listen_address_authority() {
        let auth = authorities(&[("127.0.0.1", 7037)]);
        assert!(uri_points_at_self(
            "http://127.0.0.1:7037/mediator/v1/",
            &auth
        ));
    }

    #[test]
    fn https_url_with_default_port_matches() {
        let auth = authorities(&[("mediator.example.com", 443)]);
        assert!(uri_points_at_self(
            "https://mediator.example.com/mediator/v1/",
            &auth
        ));
    }

    #[test]
    fn ws_url_with_default_port_matches() {
        let auth = authorities(&[("mediator.example.com", 80)]);
        assert!(uri_points_at_self("ws://mediator.example.com/ws", &auth));
    }

    #[test]
    fn wss_url_with_default_port_matches() {
        let auth = authorities(&[("mediator.example.com", 443)]);
        assert!(uri_points_at_self("wss://mediator.example.com/ws", &auth));
    }

    #[test]
    fn host_comparison_is_case_insensitive() {
        let auth = authorities(&[("mediator.example.com", 443)]);
        assert!(uri_points_at_self("https://Mediator.Example.COM/", &auth));
    }

    #[test]
    fn different_host_does_not_match() {
        let auth = authorities(&[("127.0.0.1", 7037)]);
        assert!(!uri_points_at_self(
            "http://other.mediator.example.com:7037/",
            &auth
        ));
    }

    #[test]
    fn different_port_does_not_match() {
        let auth = authorities(&[("127.0.0.1", 7037)]);
        assert!(!uri_points_at_self(
            "http://127.0.0.1:8080/mediator/v1/",
            &auth
        ));
    }

    #[test]
    fn unparseable_uri_does_not_match() {
        let auth = authorities(&[("127.0.0.1", 7037)]);
        assert!(!uri_points_at_self("not a url", &auth));
    }

    #[test]
    fn empty_authority_set_never_matches() {
        let auth = authorities(&[]);
        assert!(!uri_points_at_self("http://127.0.0.1:7037/", &auth));
    }

    // ── IPv6 ─────────────────────────────────────────────────────────────

    /// `Url::host_str()` returns IPv6 literals wrapped in brackets
    /// (`"[::1]"`), but `SocketAddr::ip().to_string()` returns them bare
    /// (`"::1"`). Both forms must funnel through `normalize_host` so a
    /// bracketed URL host matches a bare authority key.
    #[test]
    fn ipv6_bracketed_url_matches_bare_authority() {
        let auth = authorities(&[("::1", 7037)]);
        assert!(uri_points_at_self("http://[::1]:7037/mediator/v1/", &auth));
    }

    /// And the reverse — a bracketed authority entry (e.g. one already
    /// pre-normalized by the operator) must also match a bracketed URL.
    #[test]
    fn ipv6_bracketed_authority_matches_bracketed_url() {
        let auth = authorities(&[("[::1]", 7037)]);
        assert!(uri_points_at_self("http://[::1]:7037/mediator/v1/", &auth));
    }

    /// Full IPv6 address with default https port (no explicit port in URL).
    #[test]
    fn ipv6_full_address_with_default_port_matches() {
        let auth = authorities(&[("2001:db8::1", 443)]);
        assert!(uri_points_at_self(
            "https://[2001:db8::1]/mediator/v1/",
            &auth
        ));
    }

    /// Different IPv6 address must not match.
    #[test]
    fn ipv6_different_address_does_not_match() {
        let auth = authorities(&[("::1", 7037)]);
        assert!(!uri_points_at_self(
            "http://[2001:db8::1]:7037/mediator/v1/",
            &auth
        ));
    }

    // ── URI shape variants — query, path, fragment ──────────────────────

    /// Path components are irrelevant to authority matching.
    #[test]
    fn path_does_not_affect_match() {
        let auth = authorities(&[("mediator.example.com", 443)]);
        assert!(uri_points_at_self(
            "https://mediator.example.com/very/deep/path/",
            &auth
        ));
    }

    /// Query strings are irrelevant.
    #[test]
    fn query_does_not_affect_match() {
        let auth = authorities(&[("mediator.example.com", 443)]);
        assert!(uri_points_at_self(
            "https://mediator.example.com/mediator/v1/?foo=bar&baz=1",
            &auth
        ));
    }

    /// Fragments are irrelevant.
    #[test]
    fn fragment_does_not_affect_match() {
        let auth = authorities(&[("mediator.example.com", 443)]);
        assert!(uri_points_at_self(
            "https://mediator.example.com/mediator/v1/#section",
            &auth
        ));
    }

    /// Scheme without a known default port (and no explicit port) is rejected.
    #[test]
    fn unknown_scheme_without_explicit_port_does_not_match() {
        let auth = authorities(&[("mediator.example.com", 443)]);
        assert!(!uri_points_at_self(
            "ftp://mediator.example.com/mediator/v1/",
            &auth
        ));
    }

    // ── compute_self_authorities_from integration ──────────────────────

    /// `listen_address` and `local_endpoints` together populate the
    /// authority set with normalized keys.
    #[test]
    fn compute_self_authorities_combines_bind_and_endpoints() {
        let auth = compute_self_authorities_from(
            "127.0.0.1:7037",
            &["https://mediator.example.com".to_string()],
        );
        assert!(auth.contains(&("127.0.0.1".to_string(), 7037)));
        assert!(auth.contains(&("mediator.example.com".to_string(), 443)));
        assert_eq!(auth.len(), 2);
    }

    /// IPv6 listen_address round-trips: a `[::1]`-shaped DID-Doc URI
    /// finds the `"::1"` authority cached from the bind address. This
    /// is the regression test for the IPv6 host-normalization bug.
    #[test]
    fn ipv6_listen_address_round_trips_through_authorities() {
        let auth = compute_self_authorities_from("[::1]:7037", &[]);
        assert!(uri_points_at_self("http://[::1]:7037/mediator/v1/", &auth));
    }

    /// Full IPv6 listen_address with operator-declared bracketed alias —
    /// both should normalize to the same key set.
    #[test]
    fn compute_self_authorities_normalizes_ipv6_endpoints() {
        let auth = compute_self_authorities_from(
            "[2001:db8::1]:7037",
            &["http://[2001:db8::1]:7037".to_string()],
        );
        // Single entry — the bracketed endpoint normalizes to match the bind.
        assert_eq!(auth.len(), 1);
        assert!(auth.contains(&("2001:db8::1".to_string(), 7037)));
    }

    /// Malformed `local_endpoints` entries are skipped, not fatal.
    #[test]
    fn compute_self_authorities_skips_malformed_endpoints() {
        let auth = compute_self_authorities_from(
            "127.0.0.1:7037",
            &[
                "not-a-url".to_string(),
                "ftp://no-default-port-known/".to_string(),
                "https://valid.example.com".to_string(),
            ],
        );
        // Only the bind address + the one valid HTTPS endpoint survive.
        assert!(auth.contains(&("127.0.0.1".to_string(), 7037)));
        assert!(auth.contains(&("valid.example.com".to_string(), 443)));
        assert_eq!(auth.len(), 2);
    }

    /// An empty bind + empty endpoints yields an empty authority set,
    /// which by construction never matches anything.
    #[test]
    fn compute_self_authorities_with_empty_inputs_is_empty() {
        let auth = compute_self_authorities_from("", &[]);
        assert!(auth.is_empty());
    }

    const US: &str = "did:web:mediator.example.com";
    const PEER_MEDIATOR: &str =
        "did:webvh:QmYBpFiBnQg9ijbktprYwExth6z4UdCQUzQdCBQbwVWauJ:dids.peer.example:mediator";

    fn no_authorities() -> HashSet<(String, u16)> {
        HashSet::new()
    }

    /// The default forwarding egress policy: no private range allowed.
    fn egress() -> affinidi_messaging_mediator_common::tasks::forwarding::EgressPolicy {
        affinidi_messaging_mediator_common::tasks::forwarding::forwarding_egress_policy(&[])
    }

    /// A document with one `DIDCommMessaging` service pointing at `endpoint`,
    /// plus the neighbouring service types a real VTI document carries — so the
    /// type filter is exercised, not assumed.
    fn doc_with_didcomm_endpoint(endpoint: &str) -> Document {
        serde_json::from_value(serde_json::json!({
            "id": "did:web:recipient.example.com",
            "service": [
                {
                    "id": "did:web:recipient.example.com#tsp",
                    "type": "TSPTransport",
                    "serviceEndpoint": PEER_MEDIATOR,
                },
                {
                    "id": "did:web:recipient.example.com#didcomm",
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": endpoint,
                },
                {
                    "id": "did:web:recipient.example.com#rest",
                    "type": "VTCRest",
                    "serviceEndpoint": "https://recipient.example.com",
                },
            ],
        }))
        .expect("test DID document should deserialize")
    }

    /// The regression: the VTI stack publishes `#didcomm` with the *mediator's
    /// DID* as its `serviceEndpoint`. That has to classify as indirection to
    /// follow, not as an unrecognised URI — which is what silently collapsed
    /// every cross-mediator forward to local storage.
    #[test]
    fn classify_endpoint_treats_a_did_endpoint_as_indirection() {
        assert_eq!(
            classify_endpoint(PEER_MEDIATOR, US, &no_authorities(), &egress()),
            Some(EndpointHop::Indirect(PEER_MEDIATOR.to_string()))
        );
    }

    /// And it must survive the trip through `Endpoint` deserialization —
    /// a DID parses as a `Url` (scheme `did`, cannot-be-a-base), so the DID
    /// handed to the follow-up resolve has to come back byte-identical.
    #[test]
    fn a_did_endpoint_round_trips_through_the_document() {
        let doc = doc_with_didcomm_endpoint(PEER_MEDIATOR);
        let endpoints = didcomm_endpoints(&doc);
        assert_eq!(endpoints, vec![PEER_MEDIATOR.to_string()]);
        assert_eq!(
            classify_endpoint(&endpoints[0], US, &no_authorities(), &egress()),
            Some(EndpointHop::Indirect(PEER_MEDIATOR.to_string()))
        );
    }

    #[test]
    fn classify_endpoint_keeps_our_own_did_local() {
        assert_eq!(
            classify_endpoint(US, US, &no_authorities(), &egress()),
            Some(EndpointHop::Local)
        );
    }

    #[test]
    fn a_relay_on_the_forwarding_block_list_is_refused() {
        let blocked: ahash::AHashSet<String> = [
            "did:example:mediator".to_string(),
            "https://mediator.example/api".to_string(),
            "did:example:blocked".to_string(),
        ]
        .into_iter()
        .collect();
        let hop = |endpoint: &str, relay_to: &str| RemoteHop {
            endpoint: endpoint.to_string(),
            relay_to: relay_to.to_string(),
        };

        // Our own published endpoint, quoted or not.
        assert!(blocked_relay(
            &blocked,
            "did:example:bob",
            &hop("https://mediator.example/api", "did:example:bob")
        ));
        assert!(blocked_relay(
            &blocked,
            "did:example:bob",
            &hop("\"https://mediator.example/api\"", "did:example:bob")
        ));
        // A blocked mediator named by the next hop's document.
        assert!(blocked_relay(
            &blocked,
            "did:example:bob",
            &hop("https://other.example", "did:example:blocked")
        ));
        // A blocked next hop.
        assert!(blocked_relay(
            &blocked,
            "did:example:blocked",
            &hop("https://other.example", "did:example:blocked")
        ));
        // Another spelling of a listed endpoint or DID.
        assert!(blocked_relay(
            &blocked,
            "did:example:bob",
            &hop("HTTPS://Mediator.EXAMPLE:443/api", "did:example:bob")
        ));
        assert!(blocked_relay(
            &blocked,
            "did:example:bob",
            &hop("https://mediator.example./api#x", "did:example:bob")
        ));
        assert!(blocked_relay(
            &blocked,
            "DID:Example:blocked#key-1",
            &hop("https://other.example", "did:example:bob")
        ));
        // Anything else relays.
        assert!(!blocked_relay(
            &blocked,
            "did:example:bob",
            &hop("https://other.example", "did:example:bob")
        ));
    }

    #[test]
    fn classify_endpoint_relays_a_foreign_url() {
        assert_eq!(
            classify_endpoint(
                "https://peer.example.com/inbound",
                US,
                &no_authorities(),
                &egress()
            ),
            Some(EndpointHop::Remote(
                "https://peer.example.com/inbound".to_string()
            ))
        );
    }

    /// A URL that points back at this instance under another name is local, so
    /// the mediator never relays to itself through FORWARD_Q.
    #[test]
    fn classify_endpoint_keeps_a_self_authority_url_local() {
        let authorities =
            compute_self_authorities_from("0.0.0.0:7037", &["https://us.example.com".to_string()]);
        assert_eq!(
            classify_endpoint(
                "https://us.example.com/inbound",
                US,
                &authorities,
                &egress()
            ),
            Some(EndpointHop::Local)
        );
    }

    /// Quoted URIs (the `Endpoint::Map` serialization shape) classify the same
    /// as bare ones.
    #[test]
    fn classify_endpoint_strips_json_quoting() {
        assert_eq!(
            classify_endpoint(
                "\"https://peer.example.com\"",
                US,
                &no_authorities(),
                &egress()
            ),
            Some(EndpointHop::Remote("https://peer.example.com".to_string()))
        );
    }

    /// An advertised internal endpoint is refused when the forward is routed,
    /// not queued for the processor to refuse at send.
    #[test]
    fn classify_endpoint_refuses_internal_and_metadata_urls() {
        for uri in [
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://10.0.0.5/inbound",
            "wss://169.254.169.254/",
            "https://metadata.internal/inbound",
        ] {
            assert!(
                matches!(
                    classify_endpoint(uri, US, &no_authorities(), &egress()),
                    Some(EndpointHop::NotPermitted(ref url, _)) if url == uri
                ),
                "{uri} must not be accepted as a relay hop"
            );
        }
    }

    /// `egress_allowed_cidrs` re-admits a private mesh peer for relay, but
    /// never cloud metadata.
    #[test]
    fn classify_endpoint_admits_an_allowed_private_range() {
        let cidrs =
            affinidi_messaging_mediator_common::tasks::forwarding::parse_egress_allowed_cidrs(
                "10.20.0.0/16",
            )
            .unwrap();
        let mesh =
            affinidi_messaging_mediator_common::tasks::forwarding::forwarding_egress_policy(&cidrs);
        assert_eq!(
            classify_endpoint("https://10.20.3.4/inbound", US, &no_authorities(), &mesh),
            Some(EndpointHop::Remote("https://10.20.3.4/inbound".to_string()))
        );
        for uri in ["https://10.21.0.1/inbound", "https://169.254.169.254/"] {
            assert!(
                matches!(
                    classify_endpoint(uri, US, &no_authorities(), &mesh),
                    Some(EndpointHop::NotPermitted(..))
                ),
                "{uri} is outside the allowed range"
            );
        }
    }

    /// An endpoint object's `uri` reaches the classifier as the document has
    /// it. One with control or bidirectional characters is refused; any other
    /// is relayed to exactly as written.
    #[test]
    fn classify_endpoint_refuses_control_and_bidi_characters() {
        let classify = |uri: &str| {
            let doc: Document = serde_json::from_value(serde_json::json!({
                "id": "did:web:recipient.example.com",
                "service": [{
                    "id": "did:web:recipient.example.com#didcomm",
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": [{ "uri": uri, "accept": ["didcomm/v2"] }],
                }],
            }))
            .expect("test DID document should deserialize");
            let endpoints = didcomm_endpoints(&doc);
            assert_eq!(endpoints, vec![uri.to_string()]);
            classify_endpoint(&endpoints[0], US, &no_authorities(), &egress())
        };
        for uri in [
            "https://peer.example.com/\nnext line",
            "https://peer.example.com/\u{202e}inbound",
        ] {
            assert!(
                matches!(classify(uri), Some(EndpointHop::NotPermitted(..))),
                "{uri:?} must not be accepted as a relay hop"
            );
        }
        for uri in [
            "https://peer.example.com",
            "https://Peer.Example.com:443/mediator/v1/",
        ] {
            assert_eq!(classify(uri), Some(EndpointHop::Remote(uri.to_string())));
        }
    }

    #[test]
    fn classify_endpoint_has_no_rule_for_other_shapes() {
        assert_eq!(
            classify_endpoint("not-a-url", US, &no_authorities(), &egress()),
            None
        );
        assert_eq!(
            classify_endpoint("ftp://files.example.com", US, &no_authorities(), &egress()),
            None
        );
    }

    /// The type filter keys on `DIDCommMessaging` only — a `TSPTransport`
    /// entry naming a mediator must not be mistaken for a DIDComm endpoint.
    #[test]
    fn didcomm_endpoints_selects_only_didcomm_services() {
        let doc = doc_with_didcomm_endpoint("https://peer.example.com");
        assert_eq!(
            didcomm_endpoints(&doc),
            vec!["https://peer.example.com/".to_string()]
        );
    }

    #[test]
    fn didcomm_endpoints_is_empty_without_a_didcomm_service() {
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": "did:web:recipient.example.com",
            "service": [{
                "id": "did:web:recipient.example.com#rest",
                "type": "VTCRest",
                "serviceEndpoint": "https://recipient.example.com",
            }],
        }))
        .expect("test DID document should deserialize");
        assert!(didcomm_endpoints(&doc).is_empty());
    }

    /// `delay_milli` is a whole number of milliseconds within the limit;
    /// negatives, fractions, strings and anything past the limit are refused
    /// rather than read as 0 or as their magnitude (`i64::MIN.abs()` used to
    /// overflow).
    #[test]
    fn delay_milli_is_a_whole_number_within_the_limit() {
        use serde_json::json;
        assert_eq!(parse_delay_milli(None, 1_000), Ok(0));
        assert_eq!(parse_delay_milli(Some(&json!(0)), 1_000), Ok(0));
        assert_eq!(parse_delay_milli(Some(&json!(1_000)), 1_000), Ok(1_000));
        for bad in [
            json!(1_001),
            json!(-1),
            json!(i64::MIN),
            json!(1.5),
            json!("10"),
            json!(null),
            json!(u64::MAX),
        ] {
            assert_eq!(parse_delay_milli(Some(&bad), 1_000), Err(()), "{bad}");
        }
    }

    /// A peer's hop count saturates instead of wrapping to a small number.
    #[test]
    fn a_layer_hop_count_saturates() {
        let mut msg = Message::build(
            "id".to_string(),
            "https://didcomm.org/routing/2.0/forward".to_string(),
            serde_json::json!({}),
        )
        .finalize();
        assert_eq!(layer_hop_count(&msg), 0);
        msg.extra.insert("hop_count".into(), serde_json::json!(3));
        assert_eq!(layer_hop_count(&msg), 3);
        msg.extra.insert(
            "hop_count".into(),
            serde_json::json!(u64::from(u32::MAX) + 5),
        );
        assert_eq!(layer_hop_count(&msg), u32::MAX);
        msg.extra.insert("hop_count".into(), serde_json::json!(-3));
        assert_eq!(layer_hop_count(&msg), 0);
    }

    /// Outside a relay scope the floor is 0, whatever the forward claims;
    /// inside one it is the authenticated peer's count.
    #[tokio::test]
    async fn the_hop_floor_comes_only_from_the_relay_scope() {
        assert_eq!(relay_hop_floor(), 0);
        assert_eq!(
            with_relay_hop_floor(7, async { relay_hop_floor() }).await,
            7
        );
        assert_eq!(relay_hop_floor(), 0);
    }

    /// An ephemeral forward to a recipient with no live stream has its own
    /// outcome, distinct from the uniform `delivery.refused`.
    #[test]
    fn a_recipient_not_live_is_not_a_refusal() {
        let session = Session {
            session_id: "s".into(),
            ..Default::default()
        };
        let not_live = format!("{:?}", recipient_not_live(&session, "m-1"));
        let refused = format!(
            "{:?}",
            crate::messages::delivery_refused(&session, Some("m-1".into()), "x")
        );
        assert!(not_live.contains("delivery.not_live"), "{not_live}");
        assert!(!refused.contains("delivery.not_live"));
        assert_ne!(not_live, refused);
    }
}
