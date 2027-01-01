//! Handlers for the mediator-operations Trust Tasks — the `messaging/stats/*`,
//! `messaging/queue/*`, `messaging/message/*` and `messaging/monitor/*`
//! families (trustoverip/dtgwg-trust-tasks-tf#549).
//!
//! These are what an operator console runs on: mediator-wide telemetry and
//! queue rankings for an administrator, and an account's own queues and
//! messages for its controller. Dispatch, acceptance checks and response
//! signing are shared with the account/ACL tasks in [`super::trust_tasks`].

// The handlers here are written against the 0.1 types of the `messaging/*`
// and `audit/list` tasks, which `trust-tasks-rs` marks superseded by 0.2
// (dtgwg-trust-tasks-tf#921). The tasks that have a 0.2 version serve it
// beside 0.1 through these same handlers (`trust_task_versions` lists them and
// maps the documents); the 0.1 types stay until 0.1 is withdrawn.
#![allow(deprecated)]

use crate::error_codes;
use affinidi_messaging_mediator_common::store::MediatorStoreExt;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::task_specs::messaging::{message, monitor, queue, stats};
use affinidi_messaging_mediator_common::errors::MediatorError;
use affinidi_messaging_mediator_common::store::types::{
    DeletionAuthority, DeliveryState, MessageRef, MessageScope, SentMessageState,
};
use affinidi_messaging_mediator_common::store::{PurgeFilter, ops};
use affinidi_messaging_mediator_common::types::accounts::AccountType;
use affinidi_messaging_mediator_common::types::audit::AuditAction;
use affinidi_messaging_mediator_common::types::messages::{Folder, MessageProtocol};
use http::StatusCode;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use uuid::Uuid;

use crate::SharedData;
use crate::common::authz::check_permissions;
use crate::common::authz::{self, Capability};
use crate::common::roles;
use crate::common::session::Session;
use crate::messages::protocols::mediator::record_audit;
use crate::messages::protocols::trust_tasks::{
    require_admin, serialize_err, tt_problem, tt_problem_with_args, validate_tt_basic,
};
use crate::tasks::queue_survey::{AccountQueues, FolderStats, QueueSnapshot};

/// How many messages of one queue `queue/status` reads to break it down by
/// counterparty. The breakdown covers the oldest this-many messages; a deeper
/// queue is reported on that prefix, which is where a stall shows first.
const PEER_SCAN_LIMIT: u32 = 2_000;

/// Default and maximum page size for `messaging/queue/list`.
const QUEUE_LIST_DEFAULT_LIMIT: usize = 50;
const QUEUE_LIST_MAX_LIMIT: usize = 500;

/// Handle `messaging/stats/show`: admin-only mediator-wide telemetry.
///
/// Lifetime counters come from the store, connection and forwarding state from
/// the running process, and the queue aggregate from the latest survey (absent
/// until the first one completes, a minute after start).
pub(crate) async fn consume_stats_show(
    typed: TrustTask<stats::show::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    require_admin(session, "messaging/stats/show")?;
    let (response, _) = stats_body(state, now).await?;
    let response: stats::show::v0_1::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Handle `messaging/stats/show` 0.2: 0.1's telemetry, plus the received
/// frames counted by envelope protection (`totals.receivedByEnvelope`,
/// `totals.receivedByPqKem`) and the mediator's post-quantum support
/// (`postQuantum`).
pub(crate) async fn consume_stats_show_v0_2(
    typed: TrustTask<stats::show::v0_2::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    require_admin(session, "messaging/stats/show")?;
    let (mut response, totals) = stats_body(state, now).await?;
    let non_negative = |v: i64| v.max(0) as u64;
    response["totals"]["receivedByEnvelope"] = json!({
        "pqHybrid": non_negative(totals.received_pq_hybrid),
        "classical": non_negative(totals.received_classical),
        "unencrypted": non_negative(totals.received_unencrypted),
        "unknown": non_negative(totals.received_unclassified),
    });
    // A member only for a parameter set this build can open.
    let mut by_kem = json!({});
    for kem in supported_kems() {
        by_kem[kem] = json!(non_negative(match *kem {
            "mlkem768" => totals.received_mlkem768,
            _ => totals.received_mlkem1024,
        }));
    }
    response["totals"]["receivedByPqKem"] = by_kem;
    // `receivedByEnvelope` counts transit only; the mediator's own traffic
    // (pickups, Trust Tasks, discovery, pings) is reported here instead.
    // Beside the other namespaces `stats_body` set, never in place of them.
    response["ext"][STATS_EXT_NAMESPACE] = json!({
        "ownByEnvelope": {
            "pqHybrid": non_negative(totals.own_pq_hybrid),
            "classical": non_negative(totals.own_classical),
            "unencrypted": non_negative(totals.own_unencrypted),
            "unknown": non_negative(totals.own_unclassified),
        }
    });
    if let Some(pq) = post_quantum_support(state).await {
        response["postQuantum"] = pq;
    }
    let response: stats::show::v0_2::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// The `ext` namespace of `messaging/stats/show` 0.2 members this mediator
/// adds: `ownByEnvelope`, the messages addressed to the mediator that it acted
/// on, by envelope protection.
pub(crate) const STATS_EXT_NAMESPACE: &str = "com.affinidi.mediator";

/// The ML-KEM parameter sets this build can open, as `PqKem` names.
fn supported_kems() -> &'static [&'static str] {
    if cfg!(feature = "post-quantum") {
        &["mlkem768", "mlkem1024"]
    } else {
        &[]
    }
}

/// `messaging/stats/show` 0.2 `postQuantum`: what this build can open, and
/// what the mediator's own DID document advertises. `None` (the member is
/// omitted, read as unknown) when the document cannot be resolved; then
/// nothing is said rather than that it advertises nothing.
async fn post_quantum_support(state: &SharedData) -> Option<Value> {
    #[cfg_attr(not(feature = "post-quantum"), allow(unused_mut))]
    let mut pq = json!({
        "supported": cfg!(feature = "post-quantum"),
        "kems": supported_kems(),
    });
    #[cfg(feature = "post-quantum")]
    {
        use affinidi_crypto::ml_kem::ParameterSet;
        use affinidi_did_common::document::DocumentExt;
        use affinidi_did_common::key_negotiation::{advertises_pq_hybrid, select_ml_kem_key};
        let did = &state.config.mediator_did;
        let doc = match state.did_resolver.resolve(did).await {
            Ok(resolved) => resolved.doc,
            Err(e) => {
                tracing::debug!(did = %did, "stats/show: mediator DID not resolved for postQuantum: {e}");
                return None;
            }
        };
        let ka = doc.find_key_agreement(None);
        let advertised: Vec<&str> = [
            (ParameterSet::MlKem768, "mlkem768"),
            (ParameterSet::MlKem1024, "mlkem1024"),
        ]
        .into_iter()
        .filter(|(set, _)| select_ml_kem_key(&doc, &ka, *set).is_some())
        .map(|(_, name)| name)
        .collect();
        pq["advertised"] = json!(advertised);
        pq["acceptProfile"] = json!(advertises_pq_hybrid(&doc));
    }
    #[cfg(not(feature = "post-quantum"))]
    let _ = state;
    Some(pq)
}

/// The body `messaging/stats/show` 0.1 answers with, and the store totals it
/// was built from (0.2 adds to both).
async fn stats_body(
    state: &SharedData,
    now: SystemTime,
) -> Result<
    (
        Value,
        affinidi_messaging_mediator_common::store::MetadataStats,
    ),
    MediatorError,
> {
    let totals = state.database.get_global_stats().await?;
    let forward_queue_length = state.database.forward_queue_len().await?;
    let non_negative = |v: i64| v.max(0) as u64;

    let mut response = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "startedAt": crate::common::time::rfc3339(state.service_start_timestamp),
        "uptimeSeconds": non_negative(crate::common::time::signed_secs_between(
            now,
            state.service_start_timestamp,
        )),
        "connections": {
            "websocketActive": state
                .active_websocket_count
                .load(std::sync::atomic::Ordering::Relaxed),
        },
        "totals": {
            "receivedCount": non_negative(totals.received_count),
            "receivedBytes": non_negative(totals.received_bytes),
            "sentCount": non_negative(totals.sent_count),
            "sentBytes": non_negative(totals.sent_bytes),
            "deletedCount": non_negative(totals.deleted_count),
            "deletedBytes": non_negative(totals.deleted_bytes),
            "websocketOpened": non_negative(totals.websocket_open),
            "websocketClosed": non_negative(totals.websocket_close),
            "sessionsCreated": non_negative(totals.sessions_created),
            "sessionsAuthenticated": non_negative(totals.sessions_success),
            "invitationsCreated": non_negative(totals.oob_invites_created),
            "invitationsClaimed": non_negative(totals.oob_invites_claimed),
        },
        "forwarding": {
            "queueLength": forward_queue_length,
            "queueLimit": state.limits().forward_task_queue,
            "circuitBreaker": match state.database.circuit_breaker_state() {
                "open" => "open",
                "half_open" => "halfOpen",
                _ => "closed",
            },
        },
    });
    // 0 means "no ceiling configured"; the spec says to omit it then.
    if state.config.limits.max_websocket_connections > 0 {
        response["connections"]["websocketMax"] =
            json!(state.config.limits.max_websocket_connections);
    }
    // DID multiplexing, under an extension member (the spec's `connections`
    // object is closed). This instance only: another instance's connections
    // are not counted.
    if state.config.limits.mux.enabled {
        let m = state.mux.summary().await;
        response["ext"] = json!({
            "com.affinidi.mux": {
                "scope": "instance",
                "connections": m.connections,
                "members": m.members,
                "membersByGrant": m.by_grant,
                "membersByAttach": m.by_attach,
                "membersInactive": m.inactive,
            }
        });
    }
    if let Some(snapshot) = state.queue_snapshot.latest() {
        response["queues"] = json!({
            "surveyedAt": crate::common::time::rfc3339(snapshot.taken_at),
            "accounts": snapshot.survey.accounts_surveyed,
            "truncated": snapshot.survey.truncated,
            "receive": aggregate_depth(&snapshot.survey.inbox),
            "send": aggregate_depth(&snapshot.survey.outbox),
        });
    }
    Ok((response, totals))
}

/// A folder's totals as a `QueueDepth`. `saturation` is the highest single
/// queue's and `oldestAgeSeconds` the oldest probed message's; `limit` and
/// `deliveredUnacked` have no aggregate meaning (the latter is a sample) and
/// are omitted.
fn aggregate_depth(folder: &FolderStats) -> Value {
    let mut depth = json!({ "count": folder.messages, "bytes": folder.bytes });
    if let Some(saturation) = folder.max_saturation {
        depth["saturation"] = json!(saturation);
    }
    if let Some(oldest) = &folder.oldest {
        depth["oldestAgeSeconds"] = json!(oldest.age_secs);
    }
    depth
}

/// Handle `messaging/queue/list`: admin-only ranking of accounts by queue
/// depth, bytes, oldest message or saturation.
///
/// Served from the latest survey, not a live walk: `snapshotAt` says how old
/// it is (at most about a minute), and `truncated` whether it covered every
/// account. A cursor pins the snapshot its first page came from, so paging
/// never mixes two rankings; one whose snapshot has since been replaced is
/// refused and the client starts again.
pub(crate) async fn consume_queue_list(
    typed: TrustTask<queue::list::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    use queue::list::v0_1::{PayloadSort, Queue};

    validate_tt_basic(&typed, session, mediator_did, now)?;
    require_admin(session, "messaging/queue/list")?;

    let Some(snapshot) = state.queue_snapshot.latest() else {
        return Err(tt_problem(
            session,
            "unavailable",
            "no queue survey has completed yet; the first runs a minute after start".into(),
            StatusCode::SERVICE_UNAVAILABLE,
        ));
    };

    let payload = &typed.payload;
    let receive = !matches!(payload.queue, Some(Queue::Send));
    let sort = payload.sort.unwrap_or(PayloadSort::Count);
    let min_count = payload.min_count.unwrap_or(1);
    let limit = payload
        .limit
        .map_or(QUEUE_LIST_DEFAULT_LIMIT, |n| n.get() as usize)
        .min(QUEUE_LIST_MAX_LIMIT);

    let offset = match &payload.cursor {
        None => 0,
        Some(cursor) => parse_cursor(cursor, &snapshot).ok_or_else(|| {
            tt_problem(
                session,
                "malformedRequest",
                "the cursor belongs to a queue survey that has since been replaced; \
                 start again without a cursor"
                    .into(),
                StatusCode::BAD_REQUEST,
            )
        })?,
    };

    let response = ranked_page(&snapshot, receive, sort, min_count, offset, limit);
    let response: queue::list::v0_1::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Handle `messaging/queue/status`: one account's two queues, live.
///
/// Self or admin — an omitted `did` is the requester's own account. Depth
/// comes from the account record, limits are the effective ones (the account's
/// own, else the mediator default), and each queue's oldest message is one
/// range read. With `includePeers`, each queue is also broken down by
/// counterparty: in the send queue that is *who has not collected* — a message
/// is held against its sender until the recipient deletes it, so a stalled
/// recipient shows up as the top entry in its senders' send queues.
pub(crate) async fn consume_queue_status(
    typed: TrustTask<queue::status::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    sender_kid: &Option<String>,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;

    let target = typed
        .payload
        .did
        .as_ref()
        .map_or_else(|| session.did_hash.clone(), |d| d.to_string());
    if !check_permissions(
        session,
        std::slice::from_ref(&target),
        state.config.security.block_remote_admin_msgs,
        sender_kid,
    ) {
        return Err(tt_problem(
            session,
            "permissionDenied",
            format!("not permitted to read the queues of account {target}"),
            StatusCode::FORBIDDEN,
        ));
    }
    let account = state.database.account_get(&target).await?.ok_or_else(|| {
        tt_problem(
            session,
            "messaging/queue/status:unknownAccount",
            format!("account {target} not found"),
            StatusCode::NOT_FOUND,
        )
    })?;

    let limits = state.limits();
    let receive_limit = account
        .queue_receive_limit
        .unwrap_or(limits.queued_receive_messages_soft);
    let send_limit = account
        .queue_send_limit
        .unwrap_or(limits.queued_send_messages_soft);
    let now_secs = state.clock.unix_secs();

    let receive = live_depth(
        state,
        &target,
        Folder::Inbox,
        account.receive_queue_count,
        account.receive_queue_bytes,
        receive_limit,
        now_secs,
    )
    .await;
    let send = live_depth(
        state,
        &target,
        Folder::Outbox,
        account.send_queue_count,
        account.send_queue_bytes,
        send_limit,
        now_secs,
    )
    .await;

    let mut summary = json!({ "did": target, "receive": receive, "send": send });
    if let Some(role) = account_type_name(&account._type) {
        summary["accountType"] = json!(role);
    }
    let mut response = json!({ "queues": summary });

    if let Some(top) = typed.payload.include_peers {
        let top = top.get() as usize;
        response["receivePeers"] =
            json!(peer_breakdown(state, &target, Folder::Inbox, top, now_secs).await?);
        response["sendPeers"] =
            json!(peer_breakdown(state, &target, Folder::Outbox, top, now_secs).await?);
    }

    let response: queue::status::v0_1::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// One queue's live `QueueDepth`. The oldest-message read is best-effort: a
/// queue whose age cannot be read still reports its depth.
async fn live_depth(
    state: &SharedData,
    did_hash: &str,
    folder: Folder,
    count: u32,
    bytes: u64,
    limit: i32,
    now_secs: u64,
) -> Value {
    let mut depth = json!({ "count": count, "bytes": bytes, "limit": limit.max(-1) });
    if limit > 0 {
        depth["saturation"] = json!(f64::from(count) / f64::from(limit));
    }
    if let Ok(oldest) = state
        .database
        .list_messages(did_hash, folder, Some(("-", "+")), 1)
        .await
        && let Some(first) = oldest.first()
    {
        depth["oldestAgeSeconds"] = json!(now_secs.saturating_sub(first.timestamp / 1_000));
    }
    depth
}

/// The top `top` counterparties of one queue by message count, over its oldest
/// [`PEER_SCAN_LIMIT`] messages. In an inbox the counterparty is the sender
/// (anonymous messages have none and are left out); in an outbox, the
/// recipient.
async fn peer_breakdown(
    state: &SharedData,
    did_hash: &str,
    folder: Folder,
    top: usize,
    now_secs: u64,
) -> Result<Vec<Value>, MediatorError> {
    let inbox = matches!(folder, Folder::Inbox);
    let messages = state
        .database
        .list_messages(did_hash, folder, Some(("-", "+")), PEER_SCAN_LIMIT)
        .await?;

    // peer → (count, bytes, oldest arrival ms)
    let mut peers: HashMap<String, (u64, u64, u64)> = HashMap::new();
    for m in &messages {
        let peer = if inbox {
            &m.from_address
        } else {
            &m.to_address
        };
        let Some(peer) = peer else { continue };
        let entry = peers.entry(peer.clone()).or_insert((0, 0, u64::MAX));
        entry.0 += 1;
        entry.1 += m.size;
        entry.2 = entry.2.min(m.timestamp);
    }
    let mut ranked: Vec<(String, (u64, u64, u64))> = peers.into_iter().collect();
    ranked.sort_by(|a, b| b.1.0.cmp(&a.1.0).then_with(|| a.0.cmp(&b.0)));
    Ok(ranked
        .into_iter()
        .take(top)
        .map(|(peer, (count, bytes, oldest_ms))| {
            json!({
                "peer": peer,
                "count": count,
                "bytes": bytes,
                "oldestAgeSeconds": now_secs.saturating_sub(oldest_ms / 1_000),
            })
        })
        .collect())
}

/// Default and maximum page size for `messaging/message/list`, and how many
/// entries one call may examine when a `peer` filter skips most of them.
const MESSAGE_LIST_DEFAULT_LIMIT: u32 = 100;
const MESSAGE_LIST_MAX_LIMIT: u32 = 500;
const MESSAGE_LIST_MAX_SCAN: u32 = 5_000;
/// Entries read per store call while listing. Fixed, so a small `limit` with
/// a `peer` filter that skips most entries does not turn one call into
/// thousands of one-entry reads.
const MESSAGE_LIST_SCAN_CHUNK: u32 = 500;

/// The largest stored message `messaging/message/get` returns (10 MiB, the
/// spec's `message` bound).
const MESSAGE_GET_MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Resolve the account a self-or-admin message task targets, and authorise it.
///
/// An omitted `did` is the requester's own account, which additionally needs
/// the `local` capability — the same gate as the REST `/list` and `/delete`
/// routes, since only a locally served account has queues here.
/// Another account needs admin standing.
fn message_target(
    did: Option<String>,
    state: &SharedData,
    session: &Session,
    sender_kid: &Option<String>,
) -> Result<String, MediatorError> {
    let target = did.unwrap_or_else(|| session.did_hash.clone());
    if target == session.did_hash {
        if authz::require_capability(&session.acls, Capability::Local).is_err() {
            return Err(tt_problem(
                session,
                "permissionDenied",
                "the account is not local to this mediator".into(),
                StatusCode::FORBIDDEN,
            ));
        }
    } else if !check_permissions(
        session,
        std::slice::from_ref(&target),
        state.config.security.block_remote_admin_msgs,
        sender_kid,
    ) {
        return Err(tt_problem(
            session,
            "permissionDenied",
            format!("not permitted to act on the messages of account {target}"),
            StatusCode::FORBIDDEN,
        ));
    }
    Ok(target)
}

/// The next stream id strictly after `id` (`"<ms>-<seq>"` in every backend).
fn stream_successor(id: &str) -> Option<String> {
    let (ms, seq) = id.split_once('-')?;
    let ms: u64 = ms.parse().ok()?;
    let seq: u64 = seq.parse().ok()?;
    Some(format!("{ms}-{}", seq.checked_add(1)?))
}

/// Handle `messaging/message/list`: stored-message metadata for one queue,
/// oldest first. Never a body. Self (with `local`) or admin.
///
/// `peer` narrows to one counterparty — the sender in a receive queue, the
/// recipient in a send queue. The filter is applied while paging, so a page
/// may come back short with a `nextCursor`; one call examines at most
/// [`MESSAGE_LIST_MAX_SCAN`] entries.
pub(crate) async fn consume_message_list(
    typed: TrustTask<message::list::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    sender_kid: &Option<String>,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    use message::list::v0_1::Queue;

    validate_tt_basic(&typed, session, mediator_did, now)?;
    let payload = &typed.payload;
    let target = message_target(
        payload.did.as_ref().map(|d| d.to_string()),
        state,
        session,
        sender_kid,
    )?;
    if state.database.account_get(&target).await?.is_none() {
        return Err(tt_problem(
            session,
            "messaging/message/list:unknownAccount",
            format!("account {target} not found"),
            StatusCode::NOT_FOUND,
        ));
    }

    let receive = !matches!(payload.queue, Queue::Send);
    let folder = if receive {
        Folder::Inbox
    } else {
        Folder::Outbox
    };
    let limit = payload.limit.map_or(MESSAGE_LIST_DEFAULT_LIMIT, |n| {
        n.get().min(u64::from(MESSAGE_LIST_MAX_LIMIT)) as u32
    });
    let peer = payload.peer.as_ref().map(|p| p.to_string());

    let mut start = match &payload.cursor {
        Some(c) => stream_successor(c).ok_or_else(|| {
            tt_problem(
                session,
                "malformedRequest",
                "invalid cursor".into(),
                StatusCode::BAD_REQUEST,
            )
        })?,
        None => "-".to_string(),
    };
    let mut kept = Vec::new();
    let mut scanned = 0u32;
    let mut last_seen: Option<String> = None;
    let mut exhausted = false;
    'scan: while (kept.len() as u32) < limit && scanned < MESSAGE_LIST_MAX_SCAN {
        let batch = MESSAGE_LIST_SCAN_CHUNK.min(MESSAGE_LIST_MAX_SCAN - scanned);
        let page = state
            .database
            .list_messages(&target, folder.clone(), Some((&start, "+")), batch)
            .await?;
        let got = page.len() as u32;
        for (index, m) in page.into_iter().enumerate() {
            scanned += 1;
            let stream_id = if receive {
                m.receive_id.clone()
            } else {
                m.send_id.clone()
            };
            let counterparty = if receive {
                &m.from_address
            } else {
                &m.to_address
            };
            let wanted = peer
                .as_ref()
                .is_none_or(|p| counterparty.as_deref() == Some(p));
            if let Some(id) = &stream_id {
                last_seen = Some(id.clone());
            }
            if wanted {
                kept.push(m);
                if kept.len() as u32 == limit {
                    // The page is full. The queue is known to be exhausted
                    // only if this was the last entry of a short read; any
                    // entry left unread on this page is for the next cursor.
                    exhausted = index as u32 + 1 == got && got < batch;
                    break 'scan;
                }
            }
        }
        if got < batch {
            exhausted = true;
            break;
        }
        match last_seen.as_deref().and_then(stream_successor) {
            Some(next) => start = next,
            None => {
                exhausted = true;
                break;
            }
        }
    }

    // Each listed entry is one recipient's copy: the target's own in a
    // receive queue, the entry's recipient in a send queue.
    let records: Vec<MessageRef> = kept
        .iter()
        .map(|m| {
            let to = if receive {
                target.as_str()
            } else {
                m.to_address.as_deref().unwrap_or(target.as_str())
            };
            MessageRef::new(to, m.msg_id.clone())
        })
        .collect();
    // A store error is the caller's to see, not an answer quietly missing
    // its delivery state.
    let states = state.database.delivery_states(&records).await?;
    let queue_name = if receive { "receive" } else { "send" };
    let messages: Vec<Value> = kept
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let mut meta = json!({
                "msgId": m.msg_id,
                "queue": queue_name,
                "size": m.size,
                "receivedAt": millis_to_rfc3339(m.timestamp),
            });
            if let Some(from) = &m.from_address {
                meta["from"] = json!(from);
            }
            if let Some(to) = &m.to_address {
                meta["to"] = json!(to);
            }
            apply_delivery_state(&mut meta, states.get(i).cloned().flatten());
            meta
        })
        .collect();

    let mut response = json!({ "messages": messages });
    if !exhausted && let Some(last) = last_seen {
        response["nextCursor"] = json!(last);
    }
    let response: message::list::v0_1::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Handle `messaging/message/get`: one stored message, verbatim and
/// undecrypted, with its metadata.
///
/// An account's own message (with `local`); another account's only for a
/// **rootAdmin** — it is the one read here that can expose content a plain
/// admin should not see (a signed-only or plaintext DIDComm message is
/// readable without the recipient's key) — and such a read is audited. This
/// is not a pickup: the message's delivery state is unchanged. The response is
/// signed, as the spec requires, by the shared response path.
pub(crate) async fn consume_message_get(
    typed: TrustTask<message::get::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    sender_kid: &Option<String>,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let payload = &typed.payload;
    let requested = payload.did.as_ref().map(|d| d.to_string());
    let cross_account = requested.as_ref().is_some_and(|d| *d != session.did_hash);
    if cross_account && !roles::is_root(session.account_type) {
        return Err(tt_problem(
            session,
            "messaging/message/get:rootAdminRequired",
            "reading another account's stored message requires a rootAdmin".into(),
            StatusCode::FORBIDDEN,
        ));
    }
    let target = message_target(requested, state, session, sender_kid)?;
    if state.database.account_get(&target).await?.is_none() {
        return Err(tt_problem(
            session,
            "messaging/message/get:unknownAccount",
            format!("account {target} not found"),
            StatusCode::NOT_FOUND,
        ));
    }

    let msg_id = payload.msg_id.to_string();
    // `get_message` answers `None` unless `target` is the message's sender or
    // recipient — so an id from someone else's queue is indistinguishable
    // from one that does not exist.
    let Some(stored) = state.database.get_message(&target, &msg_id).await? else {
        return Err(tt_problem(
            session,
            "messaging/message/get:unknownMessage",
            format!("no message {msg_id} in the queues of account {target}"),
            StatusCode::NOT_FOUND,
        ));
    };
    if stored.size > MESSAGE_GET_MAX_BYTES {
        // The size is also the first argument, which a `trust-task-error`
        // carries as `details.size`.
        return Err(tt_problem_with_args(
            session,
            "messaging/message/get:messageTooLarge",
            format!(
                "message {msg_id} is {} bytes; the limit is {MESSAGE_GET_MAX_BYTES}",
                stored.size
            ),
            vec![stored.size.to_string()],
            StatusCode::PAYLOAD_TOO_LARGE,
        ));
    }
    let Some(body) = stored.msg.clone() else {
        return Err(tt_problem(
            session,
            "messaging/message/get:unknownMessage",
            format!("message {msg_id} has no stored body"),
            StatusCode::NOT_FOUND,
        ));
    };

    let receive = stored.to_address.as_deref() == Some(target.as_str());
    let mut meta = json!({
        "msgId": stored.msg_id,
        "queue": if receive { "receive" } else { "send" },
        "size": stored.size,
        "receivedAt": millis_to_rfc3339(stored.timestamp),
        "protocol": wire_protocol(&body),
    });
    if let Some(from) = &stored.from_address {
        meta["from"] = json!(from);
    }
    if let Some(to) = &stored.to_address {
        meta["to"] = json!(to);
    }
    let delivery = state
        .database
        .delivery_state(stored.to_address.as_deref().unwrap_or(&target), &msg_id)
        .await
        .ok()
        .flatten();
    apply_delivery_state(&mut meta, delivery);

    if cross_account {
        record_audit(
            state,
            session,
            &target,
            AuditAction::MessageRead,
            format!("read message {msg_id} ({} bytes)", stored.size),
        )
        .await;
    }

    let response: message::get::v0_1::Response =
        from_json(json!({ "meta": meta, "message": body }))?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Handle `messaging/message/status`: where each message the requester sent
/// now stands — queued, delivered, or removed and why.
///
/// Answers only for the requester's own sending: the store says `unknown` for
/// any message it did not send, identically to one that never existed, so
/// there is no administrative form and nothing to learn about another
/// account's traffic. A removed message answers from the receipt its removal
/// left (`MediatorStoreExt::delete_message`). The `local` capability is required,
/// as for every other operation on the account's own queues.
pub(crate) async fn consume_message_status(
    typed: TrustTask<message::status::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    if authz::require_capability(&session.acls, Capability::Local).is_err() {
        return Err(tt_problem(
            session,
            "permissionDenied",
            "the account is not local to this mediator".into(),
            StatusCode::FORBIDDEN,
        ));
    }

    let ids: Vec<String> = typed
        .payload
        .msg_ids
        .iter()
        .map(|id| id.to_string())
        .collect();
    let states = state
        .database
        .sent_message_states(&session.did_hash, &ids)
        .await?;
    let statuses: Vec<Value> = ids
        .iter()
        .zip(states)
        .map(|(id, sent)| {
            let (name, at_ms) = match sent {
                SentMessageState::Queued => ("queued", None),
                SentMessageState::Delivered { at_ms } => ("delivered", Some(at_ms)),
                SentMessageState::Removed(receipt) => {
                    (receipt.reason.as_str(), Some(receipt.at_ms))
                }
                _ => ("unknown", None),
            };
            let mut status = json!({ "msgId": id, "state": name });
            if let Some(at_ms) = at_ms {
                status["at"] = json!(millis_to_rfc3339(at_ms));
            }
            status
        })
        .collect();

    let response: message::status::v0_1::Response = from_json(json!({ "statuses": statuses }))?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// A `messaging/monitor/subscribe` request, read the same way at every
/// version: 0.2 extends 0.1 with `traffic` and `membership`, and 0.3 the
/// filter with `envelopes`, which an older request never carries.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubscribeRequest {
    filter: Option<crate::monitor::Filter>,
    lease_seconds: Option<i64>,
    max_events_per_second: Option<u64>,
    subscription_id: Option<String>,
    traffic: Option<bool>,
    membership: Option<crate::monitor::MembershipFilter>,
}

/// Handle `messaging/monitor/subscribe` 0.1: open or renew a leased, filtered
/// live tap on the mediator's traffic metadata (see [`crate::monitor`]). Its
/// batches are `messaging/monitor/event` 0.2, traffic only.
pub(crate) async fn consume_monitor_subscribe(
    typed: TrustTask<monitor::subscribe::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
    transport: super::trust_tasks::TaskTransport,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let request: SubscribeRequest =
        from_json(serde_json::to_value(&typed.payload).map_err(serialize_err)?)?;
    let granted = monitor_subscribe(
        request,
        crate::monitor::EventVersion::V0_2,
        state,
        session,
        transport,
    )
    .await?;
    let response: monitor::subscribe::v0_1::Response = from_json(json!({
        "subscriptionId": granted.subscription_id,
        "expiresAt": crate::common::time::rfc3339(granted.expires_at),
        "filter": granted.tap.filter.to_json(),
        "maxEventsPerSecond": granted.max_eps,
    }))?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Handle `messaging/monitor/subscribe` 0.2: as 0.1, plus the opt-in to mux
/// membership events (`membership`) and a membership-only tap
/// (`traffic: false`). Its batches are `messaging/monitor/event` 0.3. The
/// response states what the subscriber will see: `membership` only when it
/// will receive membership events, `traffic: false` only when it will
/// receive no traffic events.
pub(crate) async fn consume_monitor_subscribe_v0_2(
    typed: TrustTask<monitor::subscribe::v0_2::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
    transport: super::trust_tasks::TaskTransport,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let request: SubscribeRequest =
        from_json(serde_json::to_value(&typed.payload).map_err(serialize_err)?)?;
    let granted = monitor_subscribe(
        request,
        crate::monitor::EventVersion::V0_3,
        state,
        session,
        transport,
    )
    .await?;
    let mut response = json!({
        "subscriptionId": granted.subscription_id,
        "expiresAt": crate::common::time::rfc3339(granted.expires_at),
        "filter": granted.tap.filter.to_json(),
        "maxEventsPerSecond": granted.max_eps,
    });
    if !granted.tap.traffic {
        response["traffic"] = json!(false);
    }
    if let Some(m) = &granted.tap.membership {
        response["membership"] = m.to_json();
    }
    let response: monitor::subscribe::v0_2::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Handle `messaging/monitor/subscribe` 0.3: as 0.2, plus the `envelopes`
/// traffic filter. Its batches are `messaging/monitor/event` 0.4, whose
/// traffic events say how each message was protected as it arrived.
pub(crate) async fn consume_monitor_subscribe_v0_3(
    typed: TrustTask<monitor::subscribe::v0_3::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
    transport: super::trust_tasks::TaskTransport,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let request: SubscribeRequest =
        from_json(serde_json::to_value(&typed.payload).map_err(serialize_err)?)?;
    let granted = monitor_subscribe(
        request,
        crate::monitor::EventVersion::V0_4,
        state,
        session,
        transport,
    )
    .await?;
    let mut response = json!({
        "subscriptionId": granted.subscription_id,
        "expiresAt": crate::common::time::rfc3339(granted.expires_at),
        "filter": granted.tap.filter.to_json(),
        "maxEventsPerSecond": granted.max_eps,
    });
    if !granted.tap.traffic {
        response["traffic"] = json!(false);
    }
    if let Some(m) = &granted.tap.membership {
        response["membership"] = m.to_json();
    }
    let response: monitor::subscribe::v0_3::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Narrow `dids` to what `session` may watch: an administrator anything;
/// anyone else only its own account — an omitted `dids` is narrowed to it,
/// and naming any other account is refused rather than silently narrowed.
fn narrow_dids(
    dids: &mut Option<Vec<String>>,
    is_admin: bool,
    session: &Session,
    what: &str,
) -> Result<(), MediatorError> {
    if is_admin {
        return Ok(());
    }
    match dids {
        None => *dids = Some(vec![session.did_hash.clone()]),
        Some(d) if d.iter().all(|d| *d == session.did_hash) => {}
        Some(_) => {
            return Err(tt_problem(
                session,
                "permissionDenied",
                format!("only an administrator may monitor another account's {what}"),
                StatusCode::FORBIDDEN,
            ));
        }
    }
    Ok(())
}

/// Open or renew a subscription for `request` at either subscribe version.
///
/// An administrator may watch anything. Anyone else sees only traffic to or
/// from its own account, and only membership changes it is party to (as
/// principal or member); see [`narrow_dids`]. Membership events are sent
/// only to a subscription whose request carried `membership`, and only while
/// mux is enabled here: otherwise there are none to send, and the effective
/// tap says so by carrying no membership filter.
async fn monitor_subscribe(
    request: SubscribeRequest,
    version: crate::monitor::EventVersion,
    state: &SharedData,
    session: &Session,
    transport: super::trust_tasks::TaskTransport,
) -> Result<crate::monitor::Granted, MediatorError> {
    use crate::monitor::{
        DEFAULT_LEASE_SECONDS, DEFAULT_MAX_EVENTS_PER_SECOND, Delivery, MAX_EVENTS_PER_SECOND,
        MAX_LEASE_SECONDS, MonitorError, Tap,
    };

    let is_admin = roles::can_administer(session.account_type);
    let traffic = request.traffic.unwrap_or(true);
    if !traffic && request.filter.is_some() {
        return Err(tt_problem(
            session,
            "malformedRequest",
            "`filter` selects traffic events, which `traffic: false` turns off".into(),
            StatusCode::BAD_REQUEST,
        ));
    }
    if !traffic && request.membership.is_none() {
        return Err(tt_problem(
            session,
            "malformedRequest",
            "`traffic: false` without `membership` would select nothing".into(),
            StatusCode::BAD_REQUEST,
        ));
    }

    let mut filter = request.filter.unwrap_or_default();
    if traffic {
        narrow_dids(&mut filter.dids, is_admin, session, "traffic")?;
    }
    let mut membership = request.membership;
    if let Some(m) = &mut membership {
        narrow_dids(&mut m.dids, is_admin, session, "mux membership")?;
    }
    // No mux here, no membership events: the response must not promise any.
    if !state.config.limits.mux.enabled {
        membership = None;
    }
    let tap = Tap {
        filter,
        traffic,
        membership,
        version,
    };

    let lease = request.lease_seconds.map_or(DEFAULT_LEASE_SECONDS, |s| {
        s.clamp(10, MAX_LEASE_SECONDS as i64) as u64
    });
    let max_eps = request
        .max_events_per_second
        .map_or(DEFAULT_MAX_EVENTS_PER_SECOND, |n| {
            n.clamp(1, MAX_EVENTS_PER_SECOND)
        });
    let renew = request.subscription_id;

    // Served over the transport it was opened on: a TSP subscriber's batches
    // are sealed to its VID, which needs its encryption key. Resolving it here
    // rather than per batch also means a VID the mediator cannot resolve is
    // refused at subscribe time instead of quietly dropping every batch.
    let delivery = match transport {
        #[cfg(feature = "didcomm")]
        super::trust_tasks::TaskTransport::DidComm => Delivery::DidComm,
        #[cfg(feature = "tsp")]
        super::trust_tasks::TaskTransport::Tsp => {
            let resolved =
                crate::messages::inbound::resolve_tsp_vid(state, &session.did, &session.session_id)
                    .await?;
            Delivery::Tsp {
                encryption_key: resolved.encryption_key,
            }
        }
    };

    let granted = state
        .monitor
        .subscribe(
            state,
            &session.did,
            &session.did_hash,
            renew.as_deref(),
            tap,
            lease,
            max_eps,
            delivery,
        )
        .await
        .map_err(|e| match e {
            MonitorError::UnknownSubscription => tt_problem(
                session,
                "messaging/monitor/subscribe:unknownSubscription",
                "no such subscription held by this account".into(),
                StatusCode::NOT_FOUND,
            ),
            MonitorError::TooManySubscriptions => tt_problem(
                session,
                "messaging/monitor/subscribe:tooManySubscriptions",
                format!(
                    "this account already holds {} monitor subscriptions",
                    crate::monitor::MAX_SUBSCRIPTIONS_PER_OWNER
                ),
                StatusCode::TOO_MANY_REQUESTS,
            ),
        })?;

    // An administrator's tap can see other accounts' traffic metadata and mux
    // membership, so it is on the record: who watched which accounts, with
    // which filters, and for how long. (A non-admin's subscription is
    // confined to its own account.)
    if is_admin {
        let tap = &granted.tap;
        let traffic_dids = tap.traffic.then_some(&tap.filter.dids);
        let membership_dids = tap.membership.as_ref().map(|m| &m.dids);
        let describe = |dids: &Option<Vec<String>>| {
            dids.as_ref()
                .map_or_else(|| "all accounts".to_string(), |d| abbreviate(d))
        };
        let mut scope = Vec::new();
        if let Some(d) = traffic_dids {
            scope.push(format!("traffic of {}", describe(d)));
        }
        if let Some(d) = membership_dids {
            scope.push(format!("mux membership of {}", describe(d)));
        }
        // The one account watched, when there is exactly one; else `*`.
        let named: Vec<&[String]> = traffic_dids
            .into_iter()
            .chain(membership_dids)
            .map(|d| d.as_deref().unwrap_or_default())
            .collect();
        let target = match named.as_slice() {
            [first, rest @ ..] if first.len() == 1 && rest.iter().all(|d| d == first) => {
                first[0].as_str()
            }
            _ => "*",
        };
        let mut filters = format!("filter: {}", tap.filter.to_json());
        if !tap.traffic {
            filters = "traffic: off".to_string();
        }
        if let Some(m) = &tap.membership {
            filters.push_str(&format!(", membership: {}", m.to_json()));
        }
        record_audit(
            state,
            session,
            target,
            AuditAction::MonitorSubscribe,
            format!(
                "{} monitor {} watching {} for {lease}s ({filters})",
                if renew.is_some() { "renewed" } else { "opened" },
                granted.subscription_id,
                scope.join(" and "),
            ),
        )
        .await;
    }

    Ok(granted)
}

/// Handle `messaging/monitor/unsubscribe`: end a subscription — the owner's
/// own, or any for a rootAdmin. Another account's id answers exactly as an
/// unknown one does.
pub(crate) async fn consume_monitor_unsubscribe(
    typed: TrustTask<monitor::unsubscribe::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let subscription_id = typed.payload.subscription_id.to_string();
    let (sent, dropped) = state
        .monitor
        .unsubscribe(
            &subscription_id,
            &session.did_hash,
            roles::is_root(session.account_type),
        )
        .map_err(|_| {
            tt_problem(
                session,
                "messaging/monitor/unsubscribe:unknownSubscription",
                "no such subscription held by this account".into(),
                StatusCode::NOT_FOUND,
            )
        })?;
    if roles::can_administer(session.account_type) {
        record_audit(
            state,
            session,
            "*",
            AuditAction::MonitorUnsubscribe,
            format!("ended monitor {subscription_id} ({sent} events sent, {dropped} dropped)"),
        )
        .await;
    }
    let response: monitor::unsubscribe::v0_1::Response =
        from_json(json!({ "eventsSent": sent, "eventsDropped": dropped }))?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// Refuse a destructive operation on a privileged account's queue unless the
/// requester is a rootAdmin. An account acting on its own queue is exempt: the
/// guard protects administrators' queues from *other* administrators.
fn guard_privileged_target(
    target: &str,
    target_type: AccountType,
    session: &Session,
    code: &str,
) -> Result<(), MediatorError> {
    if !roles::may_modify_account(session.account_type, &session.did_hash, target_type, target) {
        return Err(tt_problem(
            session,
            code,
            format!("acting on the queues of privileged account {target} requires a rootAdmin"),
            StatusCode::FORBIDDEN,
        ));
    }
    Ok(())
}

/// Handle `messaging/message/delete`: remove up to 100 stored messages from
/// one account's queues, reporting each id's outcome in request order.
///
/// Self (with `local`) or admin; an admin, admin/rootAdmin or mediator account
/// needs a rootAdmin. An id not in the target account's queues is a per-item
/// `notFound` — never a whole-task failure, and never reported deleted unless
/// the store removed it. Deleting another account's messages is audited.
pub(crate) async fn consume_message_delete(
    typed: TrustTask<message::delete::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    sender_kid: &Option<String>,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let payload = &typed.payload;
    let target = message_target(
        payload.did.as_ref().map(|d| d.to_string()),
        state,
        session,
        sender_kid,
    )?;
    let Some(account) = state.database.account_get(&target).await? else {
        return Err(tt_problem(
            session,
            "messaging/message/delete:unknownAccount",
            format!("account {target} not found"),
            StatusCode::NOT_FOUND,
        ));
    };
    guard_privileged_target(
        &target,
        account._type,
        session,
        "messaging/message/delete:rootAdminRequired",
    )?;

    let own = target == session.did_hash;
    let authority = if own {
        DeletionAuthority::Owner {
            did_hash: target.clone(),
        }
    } else {
        DeletionAuthority::Admin {
            admin_did_hash: session.did_hash.clone(),
        }
    };

    let mut results = Vec::with_capacity(payload.msg_ids.len());
    let mut deleted_ids = Vec::new();
    // Ids a store error left undecided: reported per item (the item says
    // only `deleted: false`, as the pinned schema has no reason for it; the
    // ids are named under `ext`), never by abandoning the ids after them —
    // which would leave deletes already done unreported and unaudited.
    let mut failed_ids: Vec<String> = Vec::new();
    for id in &payload.msg_ids {
        let id = id.to_string();
        // Only messages the target account sends or receives are in scope;
        // `get_message` answers `None` for anything else. The delete is
        // scoped the same way: the target's own copy, else the copies it
        // sent — never a copy held for another account that the target did
        // not send, even when an admin is acting. This is an explicit queue
        // operation, not an acknowledgement (those delete the recipient's own
        // copy only), so withdrawing the target's sent copies is intended.
        let stored = match state.database.get_message(&target, &id).await {
            Ok(Some(stored)) => stored,
            Ok(None) => {
                results.push(json!({ "msgId": id, "deleted": false, "reason": "notFound" }));
                continue;
            }
            Err(e) => {
                tracing::warn!(msg_id = %crate::log_events::sender_text(&id), target = %crate::log_events::hash_log(&target), "message/delete: lookup failed: {e}");
                results.push(json!({ "msgId": id, "deleted": false }));
                failed_ids.push(id);
                continue;
            }
        };
        match state
            .database
            .delete_message_in(&id, MessageScope::Party(&target), authority.clone())
            .await
        {
            Ok(copies) => {
                // One event per copy: withdrawing what the target sent may
                // remove one per recipient.
                for copy in &copies {
                    state.monitor.deleted(
                        &id,
                        &target,
                        copy.from_did_hash.as_deref(),
                        Some(copy.to_did_hash.as_str()),
                        crate::monitor::Channel::Internal,
                        stored.msg.as_deref(),
                    );
                }
                results.push(json!({ "msgId": id, "deleted": true }));
                deleted_ids.push(id);
            }
            // Gone between the lookup and the delete (a concurrent pickup or
            // expiry): not deleted by us, so not reported as deleted.
            Err(e) if ops::is_delete_not_found(&e) => {
                results.push(json!({ "msgId": id, "deleted": false, "reason": "notFound" }));
            }
            Err(e) => {
                tracing::warn!(msg_id = %crate::log_events::sender_text(&id), target = %crate::log_events::hash_log(&target), "message/delete: delete failed: {e}");
                results.push(json!({ "msgId": id, "deleted": false }));
                failed_ids.push(id);
            }
        }
    }

    if !own && (!deleted_ids.is_empty() || !failed_ids.is_empty()) {
        record_audit(
            state,
            session,
            &target,
            AuditAction::MessageDelete,
            if failed_ids.is_empty() {
                format!(
                    "deleted {} message(s): {}",
                    deleted_ids.len(),
                    abbreviate(&deleted_ids)
                )
            } else {
                format!(
                    "outcome partial: deleted {} message(s): {}; {} failed with a store error: {}",
                    deleted_ids.len(),
                    abbreviate(&deleted_ids),
                    failed_ids.len(),
                    abbreviate(&failed_ids)
                )
            },
        )
        .await;
    }

    let mut response = json!({ "results": results });
    if !failed_ids.is_empty() {
        response["ext"] = json!({
            "com.affinidi.mediator": { "failed": failed_ids, "reason": "storageError" }
        });
    }
    let response: message::delete::v0_1::Response = from_json(response)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// The latest arrival (Unix ms, inclusive) a purge selection taken at
/// `selected_at_ms` may include: the selection instant itself, narrowed by
/// `olderThanSeconds` (measured back from it) and by `storedBefore`. The
/// store stamps arrivals in milliseconds, so `storedBefore` is floored to
/// one: a message stamped in that millisecond is "at" the instant. An
/// instant before the epoch selects nothing.
fn purge_bound_ms(
    selected_at_ms: u64,
    older_than_seconds: Option<u64>,
    stored_before: Option<SystemTime>,
) -> u64 {
    let mut bound = selected_at_ms;
    if let Some(secs) = older_than_seconds {
        bound = bound.min(selected_at_ms.saturating_sub(secs.saturating_mul(1_000)));
    }
    if let Some(at) = stored_before {
        // Before the epoch (an error) selects nothing; whole milliseconds
        // since it floor, as the store's stamps do.
        let ms = at
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        bound = bound.min(ms);
    }
    bound
}

/// `storedBefore` for an audit entry.
///
/// UTC to the millisecond (`2026-12-13T10:30:00.500Z`), the store's precision.
fn stored_before_label(stored_before: Option<SystemTime>) -> String {
    let Some(at) = stored_before else {
        return "any".to_string();
    };
    let millis = at
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_millis())
        .ok();
    match (affinidi_time::format_rfc3339_secs(at), millis) {
        (Ok(secs), Some(ms)) => format!("{}.{ms:03}Z", secs.trim_end_matches('Z')),
        // Before the epoch: full precision; it selects nothing anyway.
        (Ok(_), None) => affinidi_time::format_rfc3339(at).unwrap_or_default(),
        (Err(_), _) => "unrepresentable".to_string(),
    }
}

/// Handle `messaging/queue/purge`: remove every message in one account queue,
/// optionally only those exchanged with one counterparty, older than an age
/// or stored at or before an instant (`storedBefore`) — or, with `dryRun`,
/// report what would go and remove nothing.
///
/// A narrowed purge or a dry run takes its selection at one instant: nothing
/// stored after it is counted or removed. A confirming purge that sends
/// `storedBefore` no later than its dry run's instant can therefore never
/// remove a message the operator was not shown.
///
/// The response does not carry that instant as `selectedAt` yet: every
/// published `affinidi-messaging-sdk` (0.47.0 and older) parses this
/// response with unknown members denied, so adding the member would make
/// every existing client's purge fail. It is added once an SDK that knows it
/// has shipped (#122).
///
/// Self (with `local`) or admin; a privileged account's queue needs a
/// rootAdmin. Undelivered messages are gone, not returned to their senders.
/// Every real purge is audited, including one that removed nothing. What the
/// spec's response has no member for — messages examined, messages that
/// matched but could not be removed, and whether the walk hit its scan
/// ceiling — is reported under `ext["com.affinidi.mediator"]` rather than
/// dropped: a recovery tool must not imply a queue is emptier than it is.
pub(crate) async fn consume_queue_purge(
    typed: TrustTask<queue::purge::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    sender_kid: &Option<String>,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    use queue::purge::v0_1::Queue;

    validate_tt_basic(&typed, session, mediator_did, now)?;
    let payload = &typed.payload;
    let target = message_target(
        payload.did.as_ref().map(|d| d.to_string()),
        state,
        session,
        sender_kid,
    )?;
    let Some(account) = state.database.account_get(&target).await? else {
        return Err(tt_problem(
            session,
            "messaging/queue/purge:unknownAccount",
            format!("account {target} not found"),
            StatusCode::NOT_FOUND,
        ));
    };
    guard_privileged_target(
        &target,
        account._type,
        session,
        "messaging/queue/purge:rootAdminRequired",
    )?;

    let folder = if matches!(payload.queue, Queue::Send) {
        Folder::Outbox
    } else {
        Folder::Inbox
    };
    let dry_run = payload.dry_run.unwrap_or(false);
    let peer = payload.peer.as_ref().map(|p| p.to_string());
    let older_than = payload.older_than_seconds;
    // The instant, not the text: the generated timestamp keeps the text the
    // client sent, and the bound below must compare times.
    let stored_before = payload.stored_before.as_ref().map(|at| at.system_time());

    // Purging your own queue is your own removal (collected / withdrawn);
    // purging someone else's is the mediator's (discarded), so its senders
    // aren't told their messages were collected.
    let by = if session.did_hash == target {
        DeletionAuthority::Owner {
            did_hash: target.clone(),
        }
    } else {
        DeletionAuthority::Admin {
            admin_did_hash: session.did_hash.clone(),
        }
    };

    // Every narrowed purge and every dry run is bounded by the instant its
    // selection is taken: a message stored while the walk runs is neither
    // counted nor removed.
    let report = if peer.is_some() || older_than.is_some() || stored_before.is_some() || dry_run {
        let selected_at_ms = u64::try_from(state.clock.unix_millis()).unwrap_or(u64::MAX);
        let filter = PurgeFilter {
            peer: peer.clone(),
            arrived_before_ms: Some(purge_bound_ms(selected_at_ms, older_than, stored_before)),
            dry_run,
        };
        state
            .database
            .purge_folder_filtered_by(&target, folder.clone(), &filter, by)
            .await
    } else {
        state
            .database
            .purge_folder_by(&session.session_id, &target, folder.clone(), by)
            .await
    };
    let report =
        match report {
            Ok(report) => report,
            Err(e) => {
                // A purge that failed part-way may have removed some messages
                // already; the store cannot say how many. The audit records the
                // attempt and that its outcome is unknown, before the error goes
                // back.
                if !dry_run {
                    record_audit(
                    state,
                    session,
                    &target,
                    AuditAction::QueuePurge,
                    format!(
                        "outcome partial: purge of the {} queue failed and may have removed some \
                         messages (peer: {}, older than: {}s, stored before: {}): {e}",
                        if matches!(folder, Folder::Outbox) { "send" } else { "receive" },
                        peer.as_deref().unwrap_or("any"),
                        older_than.map_or_else(|| "any".to_string(), |s| s.to_string()),
                        stored_before_label(stored_before),
                    ),
                )
                .await;
                }
                return Err(e);
            }
        };

    let queue_name = if matches!(folder, Folder::Outbox) {
        "send"
    } else {
        "receive"
    };
    if !dry_run {
        state.monitor.purged(
            &target,
            report.count,
            report.bytes,
            crate::monitor::Channel::Internal,
        );
        record_audit(
            state,
            session,
            &target,
            AuditAction::QueuePurge,
            format!(
                "purged {} message(s), {} bytes from the {queue_name} queue (peer: {}, older than: {}s, stored before: {}){}",
                report.count,
                report.bytes,
                peer.as_deref().unwrap_or("any"),
                older_than.map_or_else(|| "any".to_string(), |s| s.to_string()),
                stored_before_label(stored_before),
                if report.failed > 0 || report.truncated {
                    format!("; {} failed, truncated: {}", report.failed, report.truncated)
                } else {
                    String::new()
                },
            ),
        )
        .await;
    }

    let response: queue::purge::v0_1::Response = from_json(json!({
        "matched": report.count + report.failed,
        "matchedBytes": report.bytes,
        "purged": if dry_run { 0 } else { report.count },
        "dryRun": dry_run,
        "ext": {
            "com.affinidi.mediator": {
                "scanned": report.scanned,
                "failed": report.failed,
                "truncated": report.truncated,
            }
        },
    }))?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// The first few ids for an audit line, with a count of the rest.
fn abbreviate(ids: &[String]) -> String {
    const SHOWN: usize = 5;
    let head = ids
        .iter()
        .take(SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    match ids.len().saturating_sub(SHOWN) {
        0 => head,
        more => format!("{head} and {more} more"),
    }
}

/// Set `deliveryState` / `deliveredAt` on a `MessageMeta` from the store's
/// record. Absent when the backend keeps no record.
fn apply_delivery_state(meta: &mut Value, state: Option<DeliveryState>) {
    let Some(state) = state else { return };
    match state.first_delivered_at_ms {
        Some(ms) => {
            meta["deliveryState"] = json!("delivered");
            meta["deliveredAt"] = json!(millis_to_rfc3339(ms));
        }
        None => meta["deliveryState"] = json!("queued"),
    }
}

/// The spec's `WireProtocol` for a stored message body.
fn wire_protocol(body: &str) -> &'static str {
    match MessageProtocol::detect(body) {
        MessageProtocol::DidComm => "didcomm",
        MessageProtocol::Tsp => "tsp",
        _ => "other",
    }
}

/// A store timestamp (Unix milliseconds) as the response writes it: UTC, `Z`,
/// `.mmm` only when the milliseconds are not zero.
fn millis_to_rfc3339(ms: u64) -> String {
    crate::common::time::rfc3339_at_unix_millis(ms)
}

/// One page of the ranking, as a `queue/list` response body.
fn ranked_page(
    snapshot: &QueueSnapshot,
    receive: bool,
    sort: queue::list::v0_1::PayloadSort,
    min_count: u64,
    offset: usize,
    limit: usize,
) -> Value {
    let mut ranked: Vec<&AccountQueues> = snapshot
        .survey
        .accounts
        .iter()
        .filter(|a| {
            u64::from(if receive {
                a.receive_count
            } else {
                a.send_count
            }) >= min_count
        })
        .collect();
    ranked.sort_by(|a, b| rank(b, a, sort, receive));

    let page: Vec<Value> = ranked
        .iter()
        .skip(offset)
        .take(limit)
        .map(|a| queue_summary(a))
        .collect();
    let next = offset + page.len();

    let mut response = json!({
        "queues": page,
        "snapshotAt": crate::common::time::rfc3339(snapshot.taken_at),
        "truncated": snapshot.survey.truncated,
    });
    if next < ranked.len() {
        response["nextCursor"] = json!(format!(
            "{}:{next}",
            affinidi_time::unix_seconds(snapshot.taken_at)
        ));
    }
    response
}

/// Order two accounts by the requested key on the chosen queue. Called as
/// `rank(b, a)` for a descending sort. A queue with no reading for the key
/// (unmeasured age, unlimited saturation) sorts after every one that has one;
/// ties fall back to depth, then DID hash, so pages are stable.
fn rank(
    a: &AccountQueues,
    b: &AccountQueues,
    sort: queue::list::v0_1::PayloadSort,
    receive: bool,
) -> Ordering {
    use queue::list::v0_1::PayloadSort;
    let key = |x: &AccountQueues| -> (u32, u64, Option<u64>, Option<f64>) {
        if receive {
            (
                x.receive_count,
                x.receive_bytes,
                x.receive_oldest_secs,
                x.receive_saturation(),
            )
        } else {
            (
                x.send_count,
                x.send_bytes,
                x.send_oldest_secs,
                x.send_saturation(),
            )
        }
    };
    let (ac, ab, ao, asat) = key(a);
    let (bc, bb, bo, bsat) = key(b);
    let primary = match sort {
        PayloadSort::Bytes => ab.cmp(&bb),
        PayloadSort::Oldest => ao.cmp(&bo),
        PayloadSort::Saturation => match (asat, bsat) {
            (Some(x), Some(y)) => x.partial_cmp(&y).unwrap_or(Ordering::Equal),
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => Ordering::Equal,
        },
        // `Count`, and any sort key a later spec version adds.
        _ => ac.cmp(&bc),
    };
    primary
        .then(ac.cmp(&bc))
        .then_with(|| b.did_hash.cmp(&a.did_hash))
}

/// One account's `QueueSummary`.
fn queue_summary(a: &AccountQueues) -> Value {
    let depth = |count: u32, bytes: u64, limit: i32, oldest: Option<u64>, sat: Option<f64>| {
        let mut d = json!({ "count": count, "bytes": bytes, "limit": limit.max(-1) });
        if let Some(s) = sat {
            d["saturation"] = json!(s);
        }
        if let Some(o) = oldest {
            d["oldestAgeSeconds"] = json!(o);
        }
        d
    };
    let mut summary = json!({
        "did": a.did_hash,
        "receive": depth(a.receive_count, a.receive_bytes, a.receive_limit, a.receive_oldest_secs, a.receive_saturation()),
        "send": depth(a.send_count, a.send_bytes, a.send_limit, a.send_oldest_secs, a.send_saturation()),
    });
    if let Some(role) = account_type_name(&a.account_type) {
        summary["accountType"] = json!(role);
    }
    summary
}

/// The spec's `AccountType` name, or `None` for a role it does not define.
fn account_type_name(role: &AccountType) -> Option<&'static str> {
    match role {
        AccountType::Standard => Some("standard"),
        AccountType::Admin => Some("admin"),
        AccountType::RootAdmin => Some("rootAdmin"),
        AccountType::Mediator => Some("mediator"),
        AccountType::Unknown => None,
    }
}

/// A `queue/list` cursor is `"<snapshot unix secs>:<offset>"`; it is valid only
/// against the snapshot it was issued from.
fn parse_cursor(cursor: &str, snapshot: &QueueSnapshot) -> Option<usize> {
    let (taken, offset) = cursor.split_once(':')?;
    (taken.parse::<i64>().ok()? == affinidi_time::unix_seconds(snapshot.taken_at)).then_some(())?;
    offset.parse().ok()
}

/// Build a generated response type from JSON. Deserialisation (rather than the
/// builders) keeps these handlers compiling when the spec gains an optional
/// member, and checks the shape against the generated types.
pub(crate) fn from_json<T: DeserializeOwned>(value: Value) -> Result<T, MediatorError> {
    serde_json::from_value(value).map_err(|e| {
        MediatorError::InternalError(
            error_codes::INTERNAL_ERROR,
            "NA".into(),
            format!("couldn't build Trust Task response: {e}"),
        )
    })
}

/// `config/patch` — change mediator limits at runtime. rootAdmin only.
///
/// Each key is checked on its own, then the patch is laid over the stored
/// overrides and coherence is checked over the result (see
/// [`overrides::plan_patch`](crate::common::config::overrides::plan_patch)),
/// so both keys of a soft/hard pair can be lowered in one patch. A bad key is
/// reported under `rejected` and does not stop the rest. The accepted keys are
/// stored as overrides, so they survive a restart, and then:
///
/// - a **live** key takes effect now and is reported `applied`;
/// - a **restart** key applies from the next start and is reported
///   `pendingRestart`.
///
/// A `null` value removes a key's override, returning it to the file/env value.
/// Nothing is applied unless the store kept the overrides.
pub(crate) async fn consume_config_patch(
    typed: TrustTask<crate::task_specs::config::patch::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    use crate::common::config::overrides::{
        KeyClass, PatchPlan, parse_stored, plan_patch, with_fields_from,
    };

    validate_tt_basic(&typed, session, mediator_did, now)?;
    if !roles::is_root(session.account_type) {
        return Err(tt_problem(
            session,
            "permissionDenied",
            "config/patch changes the mediator for every account and requires a rootAdmin".into(),
            StatusCode::FORBIDDEN,
        ));
    }

    // One change at a time: this reads the stored overrides, adds to them and
    // writes them back, and interleaved patches would lose each other's keys.
    let _one_at_a_time = state.live_limits.lock_for_patch().await;
    let storage_err = |e: MediatorError| {
        tt_problem(
            session,
            "unavailable",
            format!("the mediator could not keep configuration overrides: {e}"),
            StatusCode::SERVICE_UNAVAILABLE,
        )
    };
    let stored = state
        .database
        .config_overrides_get()
        .await
        .map_err(storage_err)?;
    let stored = parse_stored(stored.as_deref());

    // What the configuration should become: the baseline with every stored
    // override and this patch's keys laid over it.
    let baseline = (*state.live_limits.baseline()).clone();
    let PatchPlan {
        desired,
        stored,
        accepted,
        rejected,
    } = plan_patch(&baseline, &stored, &typed.payload.overrides);
    let rejected: Vec<Value> = rejected
        .into_iter()
        .map(|(key, reason)| json!({ "key": key, "reason": reason }))
        .collect();

    if !accepted.is_empty() {
        state
            .database
            .config_overrides_set(&Value::Object(stored).to_string())
            .await
            .map_err(storage_err)?;
    }

    let keys_of = |wanted: KeyClass| -> Vec<String> {
        accepted
            .iter()
            .filter(|(_, class, _)| *class == wanted)
            .map(|(key, ..)| key.clone())
            .collect()
    };
    let applied = keys_of(KeyClass::Live);
    let pending_restart = keys_of(KeyClass::Restart);
    if !applied.is_empty() {
        let live = state.limits();
        state
            .live_limits
            .set(with_fields_from(&live, &desired, &applied));
    }

    if !accepted.is_empty() {
        let detail = accepted
            .iter()
            .map(|(key, class, value)| {
                let when = if *class == KeyClass::Live {
                    "now"
                } else {
                    "at restart"
                };
                if value.is_null() {
                    format!("{key} reset ({when})")
                } else {
                    format!("{key}={value} ({when})")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        record_audit(
            state,
            session,
            &state.config.mediator_did_hash,
            AuditAction::ConfigPatch,
            detail,
        )
        .await;
    }

    let response: crate::task_specs::config::patch::v0_1::Response =
        serde_json::from_value(json!({
            "applied": applied,
            "pendingRestart": pending_restart,
            "rejected": rejected,
        }))
        .map_err(serialize_err)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

/// `config/reload` — re-read the limits from the configuration file (and the
/// environment) the mediator was started from, without a restart. rootAdmin.
///
/// The file/env limits become the new baseline; the stored `config/patch`
/// overrides are laid over it again, held to the same bounds (so an override
/// looser than a newly lowered configured value no longer applies). Live keys
/// whose value changed take effect now and are reported in `keysReloaded`;
/// restart-gated keys that changed apply from the next start and are logged.
pub(crate) async fn consume_config_reload(
    typed: TrustTask<crate::task_specs::config::reload::v0_1::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: SystemTime,
) -> Result<Value, MediatorError> {
    use crate::common::config::limits::LimitsConfig;
    use crate::common::config::overrides::{config_path, parse_stored, reload_plan};

    validate_tt_basic(&typed, session, mediator_did, now)?;
    if !roles::is_root(session.account_type) {
        return Err(tt_problem(
            session,
            "permissionDenied",
            "config/reload changes the mediator for every account and requires a rootAdmin".into(),
            StatusCode::FORBIDDEN,
        ));
    }
    let Some(path) = config_path() else {
        return Err(tt_problem(
            session,
            "unavailable",
            "this mediator was not started from a configuration file, so there is nothing to \
             reload"
                .into(),
            StatusCode::CONFLICT,
        ));
    };

    let config_err = |e: String| {
        tt_problem(
            session,
            "taskFailed",
            format!("the configuration could not be re-read, and nothing changed: {e}"),
            StatusCode::UNPROCESSABLE_ENTITY,
        )
    };
    let raw = affinidi_messaging_mediator_config::env::read_config_file(path)
        .map_err(|e| config_err(e.to_string()))?;
    // The same checks as at startup, over every setting the file holds (not
    // only `[limits]`): a value that does not read, or breaks a documented
    // invariant, fails the reload and nothing changes.
    let baseline: LimitsConfig = crate::common::config::validate_raw(&raw)
        .map_err(|e: MediatorError| config_err(e.to_string()))?;

    let _one_at_a_time = state.live_limits.lock_for_patch().await;
    let stored = state
        .database
        .config_overrides_get()
        .await
        .map_err(|e| config_err(e.to_string()))?;
    let plan = reload_plan(&state.limits(), &baseline, &parse_stored(stored.as_deref()));
    for (key, reason) in &plan.skipped {
        tracing::warn!("config/reload: stored override {key} no longer applies: {reason}");
    }
    if !plan.pending_restart.is_empty() {
        tracing::info!(
            "config/reload: {} changed in the configuration and apply from the next start",
            plan.pending_restart.join(", ")
        );
    }
    state.live_limits.set_baseline(baseline);
    state.live_limits.set(plan.live);

    record_audit(
        state,
        session,
        &state.config.mediator_did_hash,
        AuditAction::ConfigReload,
        format!(
            "reloaded {path}: now {}; at restart {}",
            if plan.reloaded.is_empty() {
                "nothing".to_string()
            } else {
                plan.reloaded.join(", ")
            },
            if plan.pending_restart.is_empty() {
                "nothing".to_string()
            } else {
                plan.pending_restart.join(", ")
            },
        ),
    )
    .await;

    let response: crate::task_specs::config::reload::v0_1::Response =
        serde_json::from_value(json!({ "keysReloaded": plan.reloaded })).map_err(serialize_err)?;
    serde_json::to_value(typed.respond_with(Uuid::new_v4().to_string(), response))
        .map_err(serialize_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::queue_survey::QueueSurvey;
    use queue::list::v0_1::PayloadSort;

    #[test]
    fn a_purge_selection_is_bounded_by_its_instant_age_and_stored_before() {
        let at = 1_700_000_000_500u64;
        let instant = |ms: i64| {
            let magnitude = std::time::Duration::from_millis(ms.unsigned_abs());
            if ms >= 0 {
                UNIX_EPOCH + magnitude
            } else {
                UNIX_EPOCH - magnitude
            }
        };
        // No narrowing: the selection instant itself.
        assert_eq!(purge_bound_ms(at, None, None), at);
        // An age is measured back from the instant.
        assert_eq!(purge_bound_ms(at, Some(10), None), at - 10_000);
        // storedBefore earlier than the instant narrows; later does not widen.
        assert_eq!(
            purge_bound_ms(at, None, Some(instant(at as i64 - 7))),
            at - 7
        );
        assert_eq!(
            purge_bound_ms(at, None, Some(instant(at as i64 + 60_000))),
            at
        );
        // Combined: the tighter of the two.
        assert_eq!(
            purge_bound_ms(at, Some(1), Some(instant(at as i64 - 5_000))),
            at - 5_000
        );
        assert_eq!(
            purge_bound_ms(at, Some(10), Some(instant(at as i64 - 5_000))),
            at - 10_000
        );
        // Sub-millisecond precision floors to the store's millisecond.
        let fine = affinidi_time::parse_rfc3339("2023-11-14T22:13:20.123999Z").unwrap();
        assert_eq!(
            purge_bound_ms(u64::MAX, None, Some(fine)),
            1_700_000_000_123
        );
        // Before the epoch: nothing.
        assert_eq!(purge_bound_ms(at, None, Some(instant(-1))), 0);
    }

    #[test]
    fn stored_before_is_read_as_an_instant_whatever_its_offset() {
        // The same instant written with two offsets: the generated type keeps
        // each text, so only the instant may decide the bound.
        let utc = affinidi_time::Rfc3339Timestamp::parse("2023-11-14T22:13:20.123Z").unwrap();
        let ist = affinidi_time::Rfc3339Timestamp::parse("2023-11-15T03:43:20.123+05:30").unwrap();
        assert_ne!(utc, ist);
        let bound = |t: &affinidi_time::Rfc3339Timestamp| {
            purge_bound_ms(u64::MAX, None, Some(t.system_time()))
        };
        assert_eq!(bound(&utc), 1_700_000_000_123);
        assert_eq!(bound(&ist), 1_700_000_000_123);
        // The audit label is UTC to the millisecond either way.
        assert_eq!(
            stored_before_label(Some(ist.system_time())),
            "2023-11-14T22:13:20.123Z"
        );
        assert_eq!(
            stored_before_label(Some(
                affinidi_time::parse_rfc3339("2023-11-14T22:13:20Z").unwrap()
            )),
            "2023-11-14T22:13:20.000Z"
        );
        assert_eq!(stored_before_label(None), "any");
    }

    fn account(did: &str, recv: u32, recv_limit: i32, oldest: Option<u64>) -> AccountQueues {
        AccountQueues {
            did_hash: did.into(),
            account_type: AccountType::Standard,
            receive_count: recv,
            receive_bytes: u64::from(recv) * 100,
            receive_limit: recv_limit,
            send_count: 0,
            send_bytes: 0,
            send_limit: 1000,
            receive_oldest_secs: oldest,
            send_oldest_secs: None,
        }
    }

    fn snapshot(accounts: Vec<AccountQueues>) -> QueueSnapshot {
        QueueSnapshot {
            taken_at: crate::common::time::from_unix_secs(1_800_000_000),
            survey: QueueSurvey {
                accounts,
                ..QueueSurvey::default()
            },
        }
    }

    fn dids(page: &Value) -> Vec<&str> {
        page["queues"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| q["did"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn ranks_by_depth_and_pages_with_a_snapshot_cursor() {
        let snap = snapshot(vec![
            account("a", 5, 100, None),
            account("b", 50, 100, None),
            account("c", 20, 100, None),
        ]);
        let first = ranked_page(&snap, true, PayloadSort::Count, 1, 0, 2);
        assert_eq!(dids(&first), ["b", "c"]);
        let cursor = first["nextCursor"].as_str().unwrap();
        // Wire forms unchanged from the chrono build: the instant as chrono
        // serialized it, the cursor keyed by its Unix seconds.
        assert_eq!(first["snapshotAt"], "2027-01-15T08:00:00Z");
        assert_eq!(cursor, "1800000000:2");
        let offset = parse_cursor(cursor, &snap).expect("cursor is valid for its snapshot");
        let second = ranked_page(&snap, true, PayloadSort::Count, 1, offset, 2);
        assert_eq!(dids(&second), ["a"]);
        assert!(
            second.get("nextCursor").is_none(),
            "last page has no cursor"
        );
        // The page shape is exactly the generated response type.
        let _: queue::list::v0_1::Response = from_json(first).unwrap();
    }

    #[test]
    fn a_cursor_from_an_older_snapshot_is_refused() {
        let snap = snapshot(vec![account("a", 1, 10, None)]);
        assert!(parse_cursor("1799999940:1", &snap).is_none());
        assert!(parse_cursor("garbage", &snap).is_none());
    }

    #[test]
    fn saturation_ranks_unlimited_queues_last() {
        // "b" is deeper but unlimited: it has no saturation and must not
        // outrank a queue that is actually close to its limit.
        let snap = snapshot(vec![
            account("a", 90, 100, None),
            account("b", 500, -1, None),
            account("c", 10, 100, None),
        ]);
        let page = ranked_page(&snap, true, PayloadSort::Saturation, 1, 0, 10);
        assert_eq!(dids(&page), ["a", "c", "b"]);
    }

    #[test]
    fn oldest_ranks_unmeasured_queues_last_and_min_count_filters() {
        let snap = snapshot(vec![
            account("a", 3, 100, Some(60)),
            account("b", 9, 100, None),
            account("c", 4, 100, Some(3600)),
            account("d", 1, 100, Some(99999)),
        ]);
        let page = ranked_page(&snap, true, PayloadSort::Oldest, 2, 0, 10);
        assert_eq!(dids(&page), ["c", "a", "b"], "d is below minCount");
    }
}
