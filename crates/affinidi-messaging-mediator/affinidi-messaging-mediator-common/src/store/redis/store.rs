//! Redis-backed [`MediatorStore`] implementation.
//!
//! This is the multi-mediator backend: cross-process pub/sub via Redis
//! `PUBLISH`/`SUBSCRIBE`, atomic composite operations via the bundled
//! Lua functions in `conf/atm-functions.lua`.
//!
//! The implementation is split across [`crate::database`] for
//! readability — each topic (accounts, ACLs, sessions, forwarding,
//! streaming, etc.) lives in its own submodule as inherent methods on
//! `RedisStore`. The `MediatorStore` trait impl below delegates to
//! those inherent methods. The store maintains a per-mediator-UUID
//! broadcast channel for live streaming so multiple in-process
//! subscribers can share one Redis pubsub bridge.

use crate::circuit_breaker::CircuitBreaker;
use crate::database::keys::Keys;
use crate::error_codes;
use crate::store::redis::database::cluster_scripts::MARK_DELIVERED;
use crate::store::{
    DeliveryDecision, DeliveryMarkReport, DeliveryState, MessageRef, MessageScope,
    OUTBOX_RECEIPT_TTL, OutboxReceipt, POISON_ATTEMPTS, RemovedCopy, SentMessageState,
    StoredMessageRef, mux, ops, prelude::*,
};

/// Whether a per-recipient receipt is still within [`OUTBOX_RECEIPT_TTL`]. Its
/// hash lives as long as the latest removal, so older fields are dropped here.
fn receipt_is_current(receipt: &OutboxReceipt) -> bool {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    receipt.at_ms + OUTBOX_RECEIPT_TTL.as_millis() as u64 > now_ms
}
use crate::types::{
    accounts::{
        Account, AccountActivity, AccountStats, AccountStatsDelta, AccountType, ActivityKind,
        MediatorAccountList, ProtocolCounts, StatsDirection, StatsWire,
    },
    acls::{AccessListModeType, MediatorACLSet},
    acls_handler::{
        MediatorACLGetResponse, MediatorAccessListAddResponse, MediatorAccessListGetResponse,
        MediatorAccessListListResponse,
    },
    audit::{AuditLogEntry, MediatorAuditLogList},
    messages::{FetchOptions, Folder, GetMessagesResponse, MessageList, MessageListElement},
};
use crate::{
    database::{DatabaseHandler, RedisConnection},
    errors::MediatorError,
    store::{
        AccessListUpdate, AccessListUpdateOutcome, AccountUpdate, DeletionAuthority, ExpiryReport,
        ForwardQueueClaimPage, ForwardQueueEntry, InboxStatusReply, MessageMetaData, MetadataStats,
        PubSubRecord, RefreshRotation, Session, SessionSweepReport, StatCounter, StoreHealth,
        StreamingClientState, TrustTaskClaim, TspRelationshipRecord, tsp_relationship_key,
    },
};
use async_trait::async_trait;
use redis::{Value, aio::MultiplexedConnection, from_redis_value};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, broadcast};
use tokio_stream::StreamExt;
use tracing::{debug, warn};

/// The key holding the mediator's `config/patch` overrides, a JSON object.
const CONFIG_OVERRIDES_KEY: &str = "MEDIATOR_CONFIG_OVERRIDES";

/// The hash holding each account's wake record (`messaging/wake/set`), keyed
/// by DID hash. One key, so it is slot-safe in cluster mode.
const WAKE_HANDLES_KEY: &str = "WAKE_HANDLES";
/// Hash of `tsp_relationship_key` → [`TspRelationshipRecord`] (JSON).
const TSP_RELATIONSHIPS_KEY: &str = "TSP_RELATIONSHIPS";
/// The hash of account hash → DID kept in `security.did_privacy_mode =
/// "permissive"`. One key, so it is slot-safe in cluster mode.
const DID_RECORDS_KEY: &str = "DID_RECORDS";
/// The `did_privacy_mode` the store was last started in.
const DID_PRIVACY_MODE_KEY: &str = "DID_PRIVACY_MODE";
/// The log pseudonym key (hex), shared by every instance on this store
/// (`crate::log_pseudonym`). A secret: never logged.
const LOG_PSEUDONYM_KEY: &str = "LOG_PSEUDONYM_KEY";

/// Rebuild [`AccountStats`] from the stored hash. A missing field is a
/// counter never touched, which is zero.
fn stats_from_hash(fields: HashMap<String, i64>) -> AccountStats {
    let at = |name: &str| fields.get(name).copied().unwrap_or(0).max(0) as u64;
    let counts = |side: &str| {
        let mut counts = ProtocolCounts::default();
        counts.didcomm = at(&format!("{side}_DIDCOMM"));
        counts.didcomm_v1 = at(&format!("{side}_DIDCOMM_V1"));
        counts.tsp = at(&format!("{side}_TSP"));
        counts.other = at(&format!("{side}_OTHER"));
        counts
    };
    let mut stats = AccountStats::default();
    stats.messages_received = at("RECEIVED_COUNT");
    stats.messages_sent = at("SENT_COUNT");
    stats.bytes_received = at("RECEIVED_BYTES");
    stats.bytes_sent = at("SENT_BYTES");
    stats.received_by_protocol = counts("RECEIVED");
    stats.sent_by_protocol = counts("SENT");
    stats
}

/// Pub/sub channel every instance publishes its mux grant changes on and
/// every instance subscribes to (one channel for the cluster, unlike the
/// per-instance `CHANNEL:{uuid}` delivery channels). Plain pub/sub reaches
/// every node of a cluster, so the name needs no hash tag.
const MUX_CHANGES_CHANNEL: &str = "MUX_CHANGES";

/// Slots in the local broadcast ring bridging [`MUX_CHANGES_CHANNEL`]. A
/// record is a few hashes, so this is cheap; a subscriber that falls further
/// behind sees `Lagged` and re-checks its connections in full.
const MUX_CHANGES_CAPACITY: usize = 1024;

/// The pub/sub channel one mediator's instances share traffic-monitor records
/// on: `scope` names the mediator, so deployments sharing a server (pub/sub
/// ignores the database index) never hear each other's monitor events.
fn monitor_fanout_channel(scope: &str) -> String {
    format!("MONITOR_FANOUT:{scope}")
}

/// Slots in the local broadcast ring bridging a monitor fan-out channel. A
/// receiver that falls further behind sees `Lagged` and counts the loss.
const MONITOR_FANOUT_CAPACITY: usize = 4096;

/// The two field names one counted message touches: the totals and the
/// per-protocol split. `None` for a direction this store does not keep.
fn stats_fields(delta: AccountStatsDelta) -> Option<(&'static str, &'static str, String)> {
    let (count, bytes, side) = match delta.direction {
        StatsDirection::Received => ("RECEIVED_COUNT", "RECEIVED_BYTES", "RECEIVED"),
        StatsDirection::Sent => ("SENT_COUNT", "SENT_BYTES", "SENT"),
        _ => return None,
    };
    Some((count, bytes, format!("{side}_{}", wire_field(delta.wire))))
}

/// A wire this store has no field for is counted as `OTHER`.
fn wire_field(wire: StatsWire) -> &'static str {
    match wire {
        StatsWire::DidComm => "DIDCOMM",
        StatsWire::DidCommV1 => "DIDCOMM_V1",
        StatsWire::Tsp => "TSP",
        _ => "OTHER",
    }
}

const ACTIVITY_RECEIVED: &str = "RECEIVED";
const ACTIVITY_AUTHENTICATED: &str = "AUTHENTICATED";

/// `None` for a kind this store does not keep.
fn activity_field(kind: ActivityKind) -> Option<&'static str> {
    match kind {
        ActivityKind::Received => Some(ACTIVITY_RECEIVED),
        ActivityKind::Authenticated => Some(ACTIVITY_AUTHENTICATED),
        _ => None,
    }
}

/// Removes `mediator_uuid`'s broadcast channel from `channels` if it is still
/// the one `sender` belongs to. Once the bridge's own clone is dropped too,
/// subscribers see `Closed` and resubscribe onto a fresh bridge. A channel a
/// newer bridge already installed is left alone.
async fn retire_bridge<T>(
    channels: &Mutex<HashMap<String, broadcast::Sender<T>>>,
    mediator_uuid: &str,
    sender: &broadcast::Sender<T>,
) {
    let mut channels = channels.lock().await;
    if channels
        .get(mediator_uuid)
        .is_some_and(|current| current.same_channel(sender))
    {
        channels.remove(mediator_uuid);
    }
}

/// Fallback ring size when no tuning is supplied. Production derives this from
/// `limits.pubsub_buffer / limits.message_size` via `with_pubsub_capacity`.
const PUBSUB_BROADCAST_CAPACITY: usize = 32;
const STATIC_TIMESLOT_BATCH: u32 = 100;

/// How long an expiry bucket that couldn't be cleared waits before the
/// sweeper tries it again, in seconds.
const EXPIRY_RETRY_SECS: u64 = 60;

/// Redis-backed [`MediatorStore`].
///
/// Holds the Redis connection pool (`DatabaseHandler`) plus a circuit
/// breaker for fast-fail when Redis is unavailable. All composite
/// atomic ops (store/delete/fetch/expire) go through Lua functions
/// registered on the Redis server. The per-topic inherent methods that
/// implement those ops live in `crate::store::redis::database::*`.
#[derive(Clone)]
pub struct RedisStore {
    pub(crate) handler: DatabaseHandler,
    circuit_breaker: Arc<CircuitBreaker>,
    lua_scripts_path: Option<String>,
    /// The library source [`StoreLifecycle::initialize`] loads, when given
    /// (see [`with_library`](Self::with_library)); else the file at
    /// `lua_scripts_path`.
    library_source: Option<(Arc<str>, String)>,
    broadcast_channels: Arc<Mutex<HashMap<String, broadcast::Sender<PubSubRecord>>>>,
    /// Slots in the local broadcast ring that bridges Redis pub/sub to the
    /// streaming task. See `with_pubsub_capacity`.
    pubsub_capacity: usize,
    /// The bridge from [`MUX_CHANGES_CHANNEL`] to local subscribers, keyed by
    /// channel name so it retires the same way as the delivery bridges.
    mux_channels: Arc<Mutex<HashMap<String, broadcast::Sender<mux::MuxChangeRecord>>>>,
    /// The bridges from monitor fan-out channels to local subscribers.
    monitor_channels: Arc<Mutex<HashMap<String, broadcast::Sender<String>>>>,
    /// One long-lived blocking connection per forward-queue consumer (a
    /// blocking `XREADGROUP` holds its connection, so consumers cannot
    /// share one). Dropped on error and opened again on the next read.
    pub(crate) blocking_connections: Arc<std::sync::Mutex<HashMap<String, MultiplexedConnection>>>,
    /// Forward-queue consumer groups known to exist, so a read creates its
    /// group once rather than before every read; forgotten on `NOGROUP`.
    pub(crate) forward_groups: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

impl RedisStore {
    /// Construct a new `RedisStore` from a connected `DatabaseHandler`.
    ///
    /// `lua_scripts_path` should match `config.database.functions_file`
    /// from the mediator config. When `None`, [`StoreLifecycle::initialize`]
    /// returns an error — the Redis backend cannot operate without its
    /// Lua functions loaded.
    pub fn new(
        handler: DatabaseHandler,
        circuit_breaker_threshold: u32,
        circuit_breaker_recovery_secs: u64,
        lua_scripts_path: Option<String>,
    ) -> Self {
        Self {
            handler,
            circuit_breaker: Arc::new(CircuitBreaker::new(
                circuit_breaker_threshold,
                circuit_breaker_recovery_secs,
            )),
            lua_scripts_path,
            library_source: None,
            broadcast_channels: Arc::new(Mutex::new(HashMap::new())),
            pubsub_capacity: PUBSUB_BROADCAST_CAPACITY,
            mux_channels: Arc::new(Mutex::new(HashMap::new())),
            monitor_channels: Arc::new(Mutex::new(HashMap::new())),
            blocking_connections: Default::default(),
            forward_groups: Default::default(),
        }
    }

    /// Load `source` (an `atm-functions.lua` library; `origin` names it in
    /// the log) on [`StoreLifecycle::initialize`], rather than reading the
    /// file at `lua_scripts_path`. For an embedder that ships the library
    /// inside its binary; the mediator itself reads the file.
    pub fn with_library(mut self, source: impl Into<Arc<str>>, origin: impl Into<String>) -> Self {
        self.library_source = Some((source.into(), origin.into()));
        self
    }

    /// Size the local broadcast ring that bridges Redis pub/sub to the streaming
    /// task.
    ///
    /// `tokio::sync::broadcast` retains all `capacity` slots for the life of the
    /// channel — a slot is freed only when overwritten `capacity` sends later,
    /// not when a subscriber reads it. The ring is therefore a standing
    /// reservation of `capacity x message_size` bytes, so its capacity has to be
    /// derived from a byte budget. Note this bounds the *mediator's* memory; the
    /// Redis server's own memory is governed by `maxmemory` in `redis.conf`.
    pub fn with_pubsub_capacity(mut self, capacity: usize) -> Self {
        self.pubsub_capacity = capacity.max(1);
        self
    }

    /// Key names for the configured cluster mode.
    pub(crate) fn keys(&self) -> crate::database::keys::Keys {
        self.handler.keys
    }

    /// Runs `steps` as one `MULTI`/`EXEC` with cluster mode off. With it on,
    /// each step runs as its own `MULTI`/`EXEC`, in order, so a step's keys
    /// must share a slot and the steps must be ordered so a failure between
    /// them is harmless.
    pub(crate) async fn exec_steps(
        &self,
        con: &mut RedisConnection,
        steps: Vec<redis::Pipeline>,
    ) -> redis::RedisResult<()> {
        self.query_steps(con, steps).await.map(|_| ())
    }

    /// [`exec_steps`](Self::exec_steps), returning every reply in order.
    pub(crate) async fn query_steps(
        &self,
        con: &mut RedisConnection,
        steps: Vec<redis::Pipeline>,
    ) -> redis::RedisResult<Vec<Value>> {
        if self.keys().cluster_mode() {
            let mut replies = Vec::new();
            for mut step in steps {
                // A lone command is atomic already; MULTI/EXEC would only
                // add two commands.
                if step.len() > 1 {
                    step.atomic();
                }
                replies.extend(step.query_async::<Vec<Value>>(con).await?);
            }
            Ok(replies)
        } else {
            let mut all = redis::pipe();
            all.atomic();
            for cmd in steps.iter().flat_map(|step| step.cmd_iter()) {
                all.add_command(cmd.clone());
            }
            all.query_async(con).await
        }
    }

    /// Runs `independent`, then `last`, as one `MULTI`/`EXEC` with cluster
    /// mode off. With it on, the independent commands run concurrently, each
    /// on its own, and `last` runs only once all of them have succeeded. Use
    /// it where `last` must not happen before the rest, and a failure part-way
    /// is harmless. Returns every reply in order.
    pub(crate) async fn query_fanout_then(
        &self,
        con: &mut RedisConnection,
        independent: redis::Pipeline,
        last: redis::Pipeline,
    ) -> redis::RedisResult<Vec<Value>> {
        if self.keys().cluster_mode() {
            let mut replies: Vec<Value> = self.query_each(con, independent).await?;
            replies.extend(self.query_steps(con, vec![last]).await?);
            Ok(replies)
        } else {
            self.query_steps(con, vec![independent, last]).await
        }
    }

    /// Runs a pipeline of independent commands. With cluster mode off it runs
    /// as is. With it on, each command runs on its own, concurrently, so the
    /// pipeline is neither atomic nor filtered by `ignore()`: use it where the
    /// commands need neither, and read replies by position.
    pub(crate) async fn query_each<T: redis::FromRedisValue>(
        &self,
        con: &mut RedisConnection,
        pipe: redis::Pipeline,
    ) -> redis::RedisResult<Vec<T>> {
        if self.keys().cluster_mode() {
            futures_util::future::try_join_all(pipe.cmd_iter().map(|cmd| {
                let mut con = con.clone();
                async move { cmd.query_async(&mut con).await }
            }))
            .await
        } else {
            pipe.query_async(con).await
        }
    }

    /// Runs two reads as one `MULTI`/`EXEC` with cluster mode off. With it on,
    /// they run concurrently (one round trip), so each read must touch one
    /// slot and neither may depend on the other.
    pub(crate) async fn query_pair<A: redis::FromRedisValue, B: redis::FromRedisValue>(
        &self,
        con: &mut RedisConnection,
        first: redis::Cmd,
        second: redis::Cmd,
    ) -> redis::RedisResult<(A, B)> {
        if self.keys().cluster_mode() {
            let mut first_con = con.clone();
            let mut second_con = con.clone();
            futures_util::future::try_join(
                async move { first.query_async(&mut first_con).await },
                async move { second.query_async(&mut second_con).await },
            )
            .await
        } else {
            redis::pipe()
                .atomic()
                .add_command(first)
                .add_command(second)
                .query_async(con)
                .await
        }
    }

    /// The `get_status_reply` map, for cluster mode: the account's counters
    /// and inbox (one slot), then its live-streaming flag (the streaming
    /// slot). Fields match the library function's, which leaves the inbox
    /// fields out for a missing inbox and reports `0` ids for an empty one.
    async fn inbox_status_in_steps(
        &self,
        con: &mut RedisConnection,
        did_hash: &str,
    ) -> redis::RedisResult<HashMap<String, Value>> {
        type Entries = Vec<(String, Vec<String>)>;
        let keys = self.keys();
        let inbox = keys.receive_q(did_hash);
        let ((count, bytes), exists, len, oldest, newest): (
            (Option<i64>, Option<i64>),
            bool,
            i64,
            Entries,
            Entries,
        ) = redis::pipe()
            .cmd("HMGET")
            .arg(keys.did(did_hash))
            .arg("RECEIVE_QUEUE_COUNT")
            .arg("RECEIVE_QUEUE_BYTES")
            .cmd("EXISTS")
            .arg(&inbox)
            .cmd("XLEN")
            .arg(&inbox)
            .cmd("XRANGE")
            .arg(&inbox)
            .arg("-")
            .arg("+")
            .arg("COUNT")
            .arg(1)
            .cmd("XREVRANGE")
            .arg(&inbox)
            .arg("+")
            .arg("-")
            .arg("COUNT")
            .arg(1)
            .query_async(con)
            .await?;
        // Live delivery: a registration with live mode on (`<uuid>:TRUE`),
        // as the library's `get_status_reply` reads it.
        let owner: Option<String> = redis::cmd("HGET")
            .arg(keys.global_streaming())
            .arg(did_hash)
            .query_async(con)
            .await?;
        let live = owner.is_some_and(|owner| owner.ends_with(":TRUE"));

        let text = |s: String| Value::BulkString(s.into_bytes());
        let first_id = |entries: Entries| {
            text(
                entries
                    .into_iter()
                    .next()
                    .map_or_else(|| "0".to_string(), |(id, _)| id),
            )
        };
        let mut fields = HashMap::from([
            ("recipient_did".to_string(), text(did_hash.to_string())),
            ("live_delivery".to_string(), Value::Int(live.into())),
        ]);
        if let Some(count) = count {
            fields.insert("message_count".to_string(), Value::Int(count));
        }
        if let Some(bytes) = bytes {
            fields.insert("total_bytes".to_string(), Value::Int(bytes));
        }
        if exists {
            fields.insert("oldest_received".to_string(), first_id(oldest));
            fields.insert("newest_received".to_string(), first_id(newest));
            fields.insert("queue_count".to_string(), Value::Int(len));
        }
        Ok(fields)
    }

    /// Get a clone of the auto-reconnecting multiplexed Redis connection.
    /// Protected by circuit breaker for fast-fail when Redis is unavailable:
    /// the connection reports the outcome of each command it sends to the
    /// breaker, so the breaker sees real command failures (handing out a
    /// clone cannot fail, and records nothing).
    pub async fn get_connection(&self) -> Result<RedisConnection, MediatorError> {
        if !self.circuit_breaker.allow_request() {
            return Err(MediatorError::DatabaseError(
                error_codes::DB_OPERATION_ERROR,
                "circuit_breaker".into(),
                "Redis circuit breaker is open — failing fast. Redis may be unavailable.".into(),
            ));
        }

        Ok(self
            .handler
            .get_async_connection()
            .await?
            .with_breaker(self.circuit_breaker.clone()))
    }

    /// Get a dedicated Redis connection with no response timeout for
    /// blocking commands (XREADGROUP BLOCK, etc.).
    pub async fn get_blocking_connection(&self) -> Result<MultiplexedConnection, MediatorError> {
        if !self.circuit_breaker.allow_request() {
            return Err(MediatorError::DatabaseError(
                error_codes::DB_OPERATION_ERROR,
                "circuit_breaker".into(),
                "Redis circuit breaker is open — failing fast. Redis may be unavailable.".into(),
            ));
        }

        match self.handler.get_blocking_connection().await {
            Ok(conn) => {
                self.circuit_breaker.record_success();
                Ok(conn)
            }
            Err(e) => {
                self.circuit_breaker.record_failure();
                Err(e)
            }
        }
    }

    /// Report a command that could not reach the server to the circuit
    /// breaker, for connections that do not report their own (the blocking
    /// and pub/sub connections).
    pub(crate) fn circuit_breaker_record_failure(&self) {
        self.circuit_breaker.record_failure();
    }

    /// Circuit breaker state, surfaced in `messaging/stats/show` and `/readyz`.
    pub fn circuit_breaker_state(&self) -> &'static str {
        self.circuit_breaker.state_str()
    }
}

impl std::fmt::Debug for RedisStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisStore")
            .field("circuit_breaker", &self.circuit_breaker_state())
            .finish()
    }
}

fn stat_counter_redis_field(counter: StatCounter) -> &'static str {
    counter.field()
}

#[async_trait]
impl StoreLifecycle for RedisStore {
    fn spans_processes(&self) -> bool {
        true
    }

    fn circuit_breaker_state(&self) -> &'static str {
        // Read-only: the breaker moves on the next request it guards (the
        // readiness probe's storage check is one), not on this read.
        self.circuit_breaker.state_str()
    }

    async fn initialize(&self) -> Result<(), MediatorError> {
        if let Some((source, origin)) = &self.library_source {
            return self.load_library(source, origin).await.map(|_| ());
        }
        let path = self.lua_scripts_path.as_ref().ok_or_else(|| {
            MediatorError::ConfigError(
                error_codes::CONFIG_ERROR,
                "RedisStore".into(),
                "lua_scripts_path is required for the Redis backend".into(),
            )
        })?;
        self.load_scripts(path).await
    }

    async fn health(&self) -> StoreHealth {
        match self.circuit_breaker_state() {
            "closed" => StoreHealth::Healthy,
            "half_open" => StoreHealth::Degraded,
            "open" => StoreHealth::Unavailable,
            _ => StoreHealth::Healthy,
        }
    }

    async fn shutdown(&self) -> Result<(), MediatorError> {
        // Drop all broadcast channels — subscribers see Closed and the
        // bridge tasks exit. The underlying Database's connection
        // manager drops with the store.
        self.broadcast_channels.lock().await.clear();
        self.mux_channels.lock().await.clear();
        Ok(())
    }
}

#[async_trait]
impl MessageStore for RedisStore {
    async fn store_message(
        &self,
        session_id: &str,
        message: &str,
        to_did_hash: &str,
        from_hash: Option<&str>,
        expires_at: u64,
        queue_maxlen: usize,
    ) -> Result<String, MediatorError> {
        self.store_message(
            session_id,
            message,
            to_did_hash,
            from_hash,
            expires_at,
            queue_maxlen,
        )
        .await
    }

    async fn delete_message_in(
        &self,
        message_hash: &str,
        scope: MessageScope<'_>,
        by: DeletionAuthority,
    ) -> Result<Vec<RemovedCopy>, MediatorError> {
        let (did_hash, admin) = match &by {
            DeletionAuthority::Owner { did_hash } => (did_hash.as_str(), None),
            DeletionAuthority::Admin { admin_did_hash } => {
                // Pass the admin DID as both requester and admin so the
                // Lua permission check accepts the system delete.
                (admin_did_hash.as_str(), Some(admin_did_hash.as_str()))
            }
        };
        self.handler
            .delete_message(None, did_hash, message_hash, scope, admin, None)
            .await
    }

    async fn acknowledged(&self, to_did_hash: &str, msg_id: &str) -> Result<bool, MediatorError> {
        if !ops::is_message_id(msg_id) {
            return Ok(false);
        }
        let mut conn = self.get_connection().await?;
        redis::cmd("EXISTS")
            .arg(self.keys().acknowledged(to_did_hash, msg_id))
            .query_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &err,
                    format!("Couldn't read the acknowledgement: {err}"),
                )
            })
    }

    async fn outbox_receipts(
        &self,
        from_did_hash: &str,
        msg_id: &str,
    ) -> Result<Vec<(String, OutboxReceipt)>, MediatorError> {
        if !ops::is_message_id(msg_id) {
            return Ok(Vec::new());
        }
        let mut conn = self.get_connection().await?;
        let raw: HashMap<String, String> = redis::cmd("HGETALL")
            .arg(self.keys().outbox_receipts(from_did_hash, msg_id))
            .query_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &err,
                    format!("Couldn't read outbox receipts: {err}"),
                )
            })?;
        Ok(raw
            .into_iter()
            .filter_map(|(to, raw)| Some((to, OutboxReceipt::decode(&raw)?)))
            .filter(|(_, receipt)| receipt_is_current(receipt))
            .collect())
    }

    async fn mark_delivered(
        &self,
        recipient_did_hash: &str,
        msg_ids: &[String],
        now_ms: u64,
        delivered_ttl_secs: u64,
    ) -> Result<DeliveryMarkReport, MediatorError> {
        let mut report = DeliveryMarkReport::default();
        let msg_ids: Vec<String> = msg_ids
            .iter()
            .filter(|id| ops::is_message_id(id))
            .cloned()
            .collect();
        let msg_ids = msg_ids.as_slice();
        if msg_ids.is_empty() {
            return Ok(report);
        }
        let mut conn = self.get_connection().await?;

        // One script per message, sent together, on the recipient's copy
        // (`MARK_DELIVERED`): it writes nothing when the copy is gone, so a
        // mark racing a delete or the expiry sweeper cannot recreate the
        // metadata hash as an orphan — `HSETNX`/`HINCRBY` would create it on
        // a missing key. The script is not part of the function library, for
        // the reasons on `MessageStore::mark_delivered`.
        //
        // `HSETNX` on the first-delivery stamp is what makes the stamp itself
        // idempotent: the first handover wins and a redelivery leaves it
        // alone, with no read-modify-write and no race between two pickups.
        let deadline = if delivered_ttl_secs == 0 {
            0
        } else {
            now_ms / 1_000 + delivered_ttl_secs
        };
        let keys = self.keys();
        let replies: Vec<Vec<i64>> =
            match futures_util::future::try_join_all(msg_ids.iter().map(|id| {
                let mut conn = conn.clone();
                async move {
                    MARK_DELIVERED
                        .key(keys.msg_meta(id, Some(recipient_did_hash)))
                        .key(keys.msg_meta(id, None))
                        .arg(recipient_did_hash)
                        .arg(now_ms)
                        .arg(deadline)
                        .invoke_async::<Vec<i64>>(&mut conn)
                        .await
                }
            }))
            .await
            {
                Ok(replies) => replies,
                // Best-effort by the trait's contract: this is bookkeeping beside
                // a pickup that has already succeeded, and failing the pickup
                // because the bookkeeping failed would trade a real delivery for
                // a statistic.
                Err(err) => {
                    warn!(
                        "Couldn't record delivery for {} message(s): {}",
                        msg_ids.len(),
                        err
                    );
                    return Ok(report);
                }
            };

        // Bring the deadline forward, for first deliveries only, and only
        // where the script moved the record's own expiry (a legacy record,
        // which carries none, is always given the entry, as before).
        //
        // Moved: the entry is added under the deadline, then taken out of
        // the record's previous bucket, so a delivered message holds one
        // index entry, not two. Should the removal fail, the previous entry
        // stays, and the sweeper drops it as stale once it sees the record's
        // expiry is the earlier deadline, or finds the record already gone.
        let slot_key = format!("MSG_EXPIRY:{deadline}");
        let mut moving: Vec<String> = Vec::new();
        let mut previous: HashMap<u64, Vec<String>> = HashMap::new();
        for (id, reply) in msg_ids.iter().zip(replies) {
            let &[found, first, advanced, per_recipient, ref rest @ ..] = reply.as_slice() else {
                continue;
            };
            if found == 0 {
                continue;
            }
            // A script from before these fields answered four: nothing to
            // count or move for them.
            let (attempts, bytes, previous_expiry) = match rest {
                [attempts, bytes, previous_expiry, ..] => (*attempts, *bytes, *previous_expiry),
                _ => (0, 0, 0),
            };
            report.bytes += usize::try_from(bytes).unwrap_or(0);
            if first == 1 {
                report.first_delivered += 1;
            } else {
                report.redelivered += 1;
                if attempts >= i64::from(POISON_ATTEMPTS) {
                    report.poison_suspected += 1;
                }
            }
            if advanced == 1 {
                let member =
                    Keys::record_member(id, (per_recipient == 1).then_some(recipient_did_hash));
                if let Ok(slot) = u64::try_from(previous_expiry)
                    && slot > 0
                    && slot != deadline
                {
                    previous.entry(slot).or_default().push(member.clone());
                }
                moving.push(member);
            }
        }
        if moving.is_empty() {
            return Ok(report);
        }
        report.expiry_advanced = moving.len();
        // Index before bucket, as `store_message` keeps them: a failure
        // between the steps leaves an empty bucket in the index, which the
        // sweeper passes over, never ids in a bucket it can't reach. A
        // failure leaves the record due at its original entry, which the
        // sweeper accepts because the record's expiry is now earlier.
        let mut index = redis::pipe();
        index
            .cmd("ZADD")
            .arg("MSG_EXPIRY")
            .arg("NX")
            .arg(deadline)
            .arg(&slot_key);
        let mut bucket = redis::pipe();
        bucket.cmd("SADD").arg(&slot_key).arg(&moving);
        if let Err(err) = self.exec_steps(&mut conn, vec![index, bucket]).await {
            warn!("Couldn't bring delivered-message expiry forward: {err}");
            report.expiry_advanced = 0;
            return Ok(report);
        }
        // Each previous bucket in its own step (its own slot in cluster
        // mode). An emptied bucket stays listed in the index until the
        // sweeper reaches it and finds it empty.
        let steps: Vec<redis::Pipeline> = previous
            .into_iter()
            .map(|(slot, members)| {
                let mut step = redis::pipe();
                step.cmd("SREM")
                    .arg(format!("MSG_EXPIRY:{slot}"))
                    .arg(members);
                step
            })
            .collect();
        if !steps.is_empty()
            && let Err(err) = self.exec_steps(&mut conn, steps).await
        {
            debug!("Couldn't drop delivered messages' previous expiry entries: {err}");
        }
        Ok(report)
    }

    async fn sent_message_states(
        &self,
        sender_did_hash: &str,
        msg_ids: &[String],
    ) -> Result<Vec<SentMessageState>, MediatorError> {
        if msg_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.get_connection().await?;
        let keys = self.keys();
        let read_err = |err: redis::RedisError| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                &err,
                format!("Couldn't read sent-message states: {err}"),
            )
        };
        // Anything that is not a message id is `Unknown`, unread.
        let valid: Vec<&String> = msg_ids.iter().filter(|id| ops::is_message_id(id)).collect();

        // First round trip: each id's legacy record, its recipient index, the
        // requester's per-recipient receipts and its receipt from before
        // receipts were per recipient.
        let mut pipe = redis::pipe();
        for id in &valid {
            pipe.cmd("HMGET")
                .arg(keys.msg_meta(id, None))
                .arg("TO")
                .arg("FROM")
                .arg("FIRST_DELIVERED_AT");
            pipe.cmd("SMEMBERS").arg(keys.msg_recipients(id));
            pipe.cmd("HGETALL")
                .arg(keys.outbox_receipts(sender_did_hash, id));
            pipe.cmd("GET")
                .arg(keys.outbox_receipt(sender_did_hash, id));
        }
        let replies: Vec<redis::Value> = if valid.is_empty() {
            Vec::new()
        } else {
            self.query_each(&mut conn, pipe).await.map_err(read_err)?
        };
        type Row = (
            Vec<Option<String>>,
            Vec<String>,
            HashMap<String, String>,
            Option<String>,
        );
        let mut rows: Vec<Row> = Vec::with_capacity(valid.len());
        let mut replies = replies.into_iter();
        while let (Some(legacy), Some(members), Some(receipts), Some(old_receipt)) = (
            replies.next(),
            replies.next(),
            replies.next(),
            replies.next(),
        ) {
            rows.push((
                redis::from_redis_value(legacy).unwrap_or_default(),
                redis::from_redis_value(members).unwrap_or_default(),
                redis::from_redis_value(receipts).unwrap_or_default(),
                redis::from_redis_value(old_receipt).unwrap_or(None),
            ));
        }

        // Second round trip: every per-recipient copy's sender and stamp.
        let mut pipe = redis::pipe();
        let mut copies = 0;
        for (id, (_, members, _, _)) in valid.iter().zip(&rows) {
            for to in members {
                pipe.cmd("HMGET")
                    .arg(keys.msg_meta(id, Some(to)))
                    .arg("TO")
                    .arg("FROM")
                    .arg("FIRST_DELIVERED_AT");
                copies += 1;
            }
        }
        let copy_rows: Vec<Vec<Option<String>>> = if copies == 0 {
            Vec::new()
        } else {
            let replies: Vec<redis::Value> =
                self.query_each(&mut conn, pipe).await.map_err(read_err)?;
            replies
                .into_iter()
                .map(|v| redis::from_redis_value(v).unwrap_or_default())
                .collect()
        };

        let mut copy_rows = copy_rows.into_iter();
        let mut by_id: HashMap<&str, SentMessageState> = HashMap::new();
        for (id, (legacy, members, receipts, old_receipt)) in valid.iter().zip(rows) {
            // `HMGET` on a missing key answers with nulls, so no `TO` is how a
            // removed copy presents.
            let mut held: Vec<(String, Option<String>, Option<String>)> = Vec::new();
            for fields in
                std::iter::once(legacy).chain(members.iter().map_while(|_| copy_rows.next()))
            {
                if let [Some(to), from, first] = fields.as_slice() {
                    held.push((to.clone(), from.clone(), first.clone()));
                }
            }
            let held: Vec<ops::HeldMessage<'_>> = held
                .iter()
                .map(|(to, from, first)| ops::HeldMessage {
                    to_did_hash: to,
                    from_did_hash: from.as_deref(),
                    first_delivered_at_ms: first.as_ref().and_then(|v| v.parse().ok()),
                })
                .collect();
            let mut found: Vec<(String, OutboxReceipt)> = receipts
                .into_iter()
                .filter_map(|(to, raw)| Some((to, OutboxReceipt::decode(&raw)?)))
                .filter(|(_, receipt)| receipt_is_current(receipt))
                .collect();
            if let Some(receipt) = old_receipt.as_deref().and_then(OutboxReceipt::decode) {
                found.push((String::new(), receipt));
            }
            by_id.insert(
                id.as_str(),
                ops::sent_message_state(sender_did_hash, &held, &found),
            );
        }
        Ok(msg_ids
            .iter()
            .map(|id| {
                by_id
                    .get(id.as_str())
                    .copied()
                    .unwrap_or(SentMessageState::Unknown)
            })
            .collect())
    }

    async fn delivery_state(
        &self,
        recipient_did_hash: &str,
        msg_id: &str,
    ) -> Result<Option<DeliveryState>, MediatorError> {
        Ok(self
            .delivery_states(&[MessageRef::new(recipient_did_hash, msg_id)])
            .await?
            .into_iter()
            .next()
            .flatten())
    }

    async fn delivery_states(
        &self,
        records: &[MessageRef],
    ) -> Result<Vec<Option<DeliveryState>>, MediatorError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.get_connection().await?;
        let keys = self.keys();

        // One round trip for the whole batch: each recipient's copy, and the
        // legacy per-id record in case that is the copy it holds. `BYTES` and
        // `TO` tell a copy that exists (and whose it is) from a missing one,
        // which `HMGET` answers with nulls.
        let mut pipe = redis::pipe();
        for record in records {
            pipe.cmd("HMGET")
                .arg(keys.msg_meta(&record.msg_id, Some(&record.to_did_hash)))
                .arg("BYTES")
                .arg("FIRST_DELIVERED_AT")
                .arg("DELIVERY_ATTEMPTS");
            pipe.cmd("HMGET")
                .arg(keys.msg_meta(&record.msg_id, None))
                .arg("TO")
                .arg("FIRST_DELIVERED_AT")
                .arg("DELIVERY_ATTEMPTS");
        }
        let rows: Vec<Vec<Option<String>>> =
            self.query_each(&mut conn, pipe).await.map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &err,
                    format!("Couldn't batch-read delivery state: {err}"),
                )
            })?;

        let mut rows = rows.into_iter();
        let mut out = Vec::with_capacity(records.len());
        for record in records {
            let (Some(own), Some(legacy)) = (rows.next(), rows.next()) else {
                out.push(None);
                continue;
            };
            if !ops::is_message_id(&record.msg_id) {
                out.push(None);
                continue;
            }
            let fields = if own.first().is_some_and(Option::is_some) {
                own
            } else if legacy.first().cloned().flatten().as_deref()
                == Some(record.to_did_hash.as_str())
            {
                legacy
            } else {
                out.push(None);
                continue;
            };
            out.push(Some(DeliveryState {
                first_delivered_at_ms: fields.get(1).and_then(|v| v.as_ref()?.parse().ok()),
                attempts: fields
                    .get(2)
                    .and_then(|v| v.as_ref()?.parse().ok())
                    .unwrap_or(0),
            }));
        }
        Ok(out)
    }

    async fn get_messages(
        &self,
        did_hash: &str,
        msg_ids: &[String],
    ) -> Result<Vec<Option<MessageListElement>>, MediatorError> {
        // Sequential rather than pipelined, deliberately: `get_message` already
        // combines a metadata read, an ownership check and a body read, and
        // re-implementing that as a raw pipeline would put a second copy of the
        // authorisation rules in the codebase. A fair pickup asks for at most
        // `limit` of these, which is the same handful the plain fetch reads.
        let mut out = Vec::with_capacity(msg_ids.len());
        for id in msg_ids {
            out.push(self.get_message(did_hash, id).await?);
        }
        Ok(out)
    }

    async fn get_message(
        &self,
        did_hash: &str,
        msg_id: &str,
    ) -> Result<Option<MessageListElement>, MediatorError> {
        self.get_message(did_hash, msg_id).await
    }

    async fn get_message_metadata(
        &self,
        recipient_did_hash: &str,
        message_hash: &str,
    ) -> Result<MessageMetaData, MediatorError> {
        self.get_message_metadata(recipient_did_hash, message_hash)
            .await
    }

    async fn list_messages(
        &self,
        did_hash: &str,
        folder: Folder,
        range: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<MessageList, MediatorError> {
        self.list_messages(did_hash, folder, range, limit).await
    }

    async fn fetch_messages(
        &self,
        session_id: &str,
        did_hash: &str,
        options: &FetchOptions,
    ) -> Result<GetMessagesResponse, MediatorError> {
        self.fetch_messages(session_id, did_hash, options).await
    }

    async fn delete_folder_entries(
        &self,
        did_hash: &str,
        folder: Folder,
        stream_ids: &[String],
    ) -> Result<(), MediatorError> {
        if stream_ids.is_empty() {
            return Ok(());
        }
        let key = match folder {
            Folder::Inbox => self.keys().receive_q(did_hash),
            Folder::Outbox => self.keys().send_q(did_hash),
        };
        let mut conn = self.get_connection().await?;
        redis::Cmd::xdel(&key, stream_ids)
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    crate::error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("Failed to delete folder entries. Reason: {e}"),
                )
            })
    }

    async fn delete_folder_stream(
        &self,
        session_id: &str,
        did_hash: &str,
        folder: Folder,
    ) -> Result<(), MediatorError> {
        let session = Session {
            session_id: session_id.to_string(),
            ..Default::default()
        };
        self.delete_folder_stream(&session, did_hash, &folder).await
    }

    async fn peer_queue_count(&self, from_hash: &str, to_hash: &str) -> Result<u32, MediatorError> {
        // `PEER_Q:<from>` is a hash of `<to> -> count`, maintained by the
        // `store_message` / `delete_message` Lua functions. A missing key or
        // field means nothing is queued for that pair.
        let mut conn = self.get_connection().await?;
        let queued: Option<i64> = redis::cmd("HGET")
            .arg(self.keys().peer_q(from_hash))
            .arg(to_hash)
            .query_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    from_hash.into(),
                    &err,
                    format!("peer_queue_count HGET failed: {err}"),
                )
            })?;
        // Clamp: a negative value would mean the counter drifted below zero,
        // and reporting it as a huge unsigned number would wedge the gate shut.
        Ok(queued.unwrap_or(0).max(0) as u32)
    }

    async fn inbox_status(&self, did_hash: &str) -> Result<InboxStatusReply, MediatorError> {
        // Calls the `get_status_reply` Lua function and parses the
        // response into an `InboxStatusReply`. The legacy code path
        // builds a Message Pickup 3.0 reply directly in the handler;
        // here we expose the underlying data so the trait stays
        // protocol-agnostic.
        let mut conn = self.get_connection().await?;
        // The Lua function returns a map with: recipient_did,
        // message_count, total_bytes, oldest_received, newest_received,
        // queue_count, live_delivery.
        let fields: HashMap<String, Value> = if self.keys().cluster_mode() {
            self.inbox_status_in_steps(&mut conn, did_hash)
                .await
                .map_err(|err| {
                    MediatorError::database_from_redis(
                        error_codes::DB_OPERATION_ERROR,
                        did_hash.into(),
                        &err,
                        format!("inbox_status failed: {err}"),
                    )
                })?
        } else {
            let result: Value = redis::cmd("FCALL")
                .arg("get_status_reply")
                .arg(1)
                .arg(did_hash)
                .query_async(&mut conn)
                .await
                .map_err(|err| {
                    MediatorError::database_from_redis(
                        error_codes::DB_OPERATION_ERROR,
                        did_hash.into(),
                        &err,
                        format!("inbox_status Lua call failed: {err}"),
                    )
                })?;
            from_redis_value(result).map_err(|err| {
                MediatorError::DatabaseError(
                    error_codes::DB_PARSE_ERROR,
                    "NA".into(),
                    format!(
                        "inbox_status response parse failed for DID {}: {err}",
                        crate::log_pseudonym::hash_pseudonym(did_hash)
                    ),
                )
            })?
        };

        let read_str = |k: &str| -> String {
            fields
                .get(k)
                .and_then(|v| from_redis_value::<String>(v.clone()).ok())
                .unwrap_or_default()
        };
        let read_u64 = |k: &str| -> u64 {
            fields
                .get(k)
                .and_then(|v| from_redis_value::<i64>(v.clone()).ok())
                .map(|i| i.max(0) as u64)
                .unwrap_or(0)
        };
        let read_bool = |k: &str| -> bool {
            fields
                .get(k)
                .and_then(|v| from_redis_value::<bool>(v.clone()).ok())
                .unwrap_or(false)
        };

        Ok(InboxStatusReply {
            recipient_did: read_str("recipient_did"),
            message_count: read_u64("message_count"),
            total_bytes: read_u64("total_bytes"),
            oldest_received: read_str("oldest_received"),
            newest_received: read_str("newest_received"),
            queue_count: read_u64("queue_count"),
            live_delivery: read_bool("live_delivery"),
        })
    }

    async fn sweep_expired_messages(
        &self,
        now_secs: u64,
        admin_did_hash: &str,
    ) -> Result<ExpiryReport, MediatorError> {
        self.sweep_expired_messages_observed(now_secs, admin_did_hash, None)
            .await
    }

    async fn sweep_expired_messages_observed(
        &self,
        now_secs: u64,
        admin_did_hash: &str,
        on_expired: Option<crate::store::OnExpired<'_>>,
    ) -> Result<ExpiryReport, MediatorError> {
        // Replicates the legacy two-step `timeslot_scan` +
        // `expire_messages_from_timeslot` flow inline so the trait
        // doesn't have to expose the timeslot abstraction.
        let mut conn = self.get_connection().await?;
        let timeslot_keys: Vec<String> = redis::cmd("ZRANGE")
            .arg("MSG_EXPIRY")
            .arg("-inf")
            .arg(now_secs)
            .arg("BYSCORE")
            .arg("LIMIT")
            .arg(0)
            .arg(STATIC_TIMESLOT_BATCH)
            .query_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "expiry".into(),
                    &err,
                    format!("sweep_expired_messages timeslot_scan failed: {err}"),
                )
            })?;

        let mut report = ExpiryReport {
            timeslots_swept: timeslot_keys.len() as u32,
            ..Default::default()
        };

        for key in &timeslot_keys {
            let mut conn = self.get_connection().await?;
            // The bucket's own time, from its name: a deferred bucket keeps
            // its name but not its score. Records are due at or after it.
            let slot: Option<u64> = key
                .strip_prefix("MSG_EXPIRY:")
                .and_then(|ts| ts.parse().ok());
            // A message leaves its bucket only after its delete has
            // succeeded or found it already gone. Removing it first (SPOP)
            // and putting it back on failure loses it for good when the
            // put-back is refused (SADD is DENYOOM on a full database) or
            // the process dies in between. SREM and ZREM free memory, so
            // they still run at maxmemory.
            let mut bucket_cleared = true;
            // SSCAN may return a member more than once across batches.
            let mut seen: HashSet<String> = HashSet::new();
            let mut cursor: u64 = 0;
            loop {
                let (next, batch): (u64, Vec<String>) = redis::cmd("SSCAN")
                    .arg(key)
                    .arg(cursor)
                    .arg("COUNT")
                    .arg(STATIC_TIMESLOT_BATCH)
                    .query_async(&mut conn)
                    .await
                    .map_err(|err| {
                        MediatorError::database_from_redis(
                            error_codes::DB_OPERATION_ERROR,
                            "expiry".into(),
                            &err,
                            format!("sweep_expired_messages SSCAN failed: {err}"),
                        )
                    })?;

                // The batch's deletes run together (pipelined over the one
                // multiplexed connection), not one round trip after another.
                let fresh: Vec<String> = batch
                    .into_iter()
                    .filter(|member| seen.insert(member.clone()))
                    .collect();
                let outcomes = futures_util::future::join_all(fresh.iter().map(|member| {
                    let conn = conn.clone();
                    async move {
                        (
                            member,
                            self.expire_member(conn, member, admin_did_hash, slot, on_expired)
                                .await,
                        )
                    }
                }))
                .await;
                let mut done: Vec<String> = Vec::new();
                for (member, outcome) in outcomes {
                    match outcome {
                        ExpireOutcome::Expired => {
                            report.expired += 1;
                            done.push(member.clone());
                        }
                        ExpireOutcome::Gone => {
                            report.already_deleted += 1;
                            done.push(member.clone());
                        }
                        ExpireOutcome::Failed => {
                            // Left in the bucket; the next sweep retries it.
                            bucket_cleared = false;
                        }
                    }
                }

                // On failure the messages are gone but still listed; the next
                // sweep finds them not-found and unlists them then.
                if !done.is_empty()
                    && let Err(err) = redis::cmd("SREM")
                        .arg(key)
                        .arg(&done)
                        .exec_async(&mut conn)
                        .await
                {
                    warn!("sweep_expired_messages SREM on {key} failed: {err}");
                    bucket_cleared = false;
                }

                cursor = next;
                if cursor == 0 {
                    break;
                }
            }

            if !bucket_cleared {
                // Move the bucket back so it can't hold up the due ones: the
                // scan takes only the first STATIC_TIMESLOT_BATCH buckets, and
                // a message whose delete keeps failing would otherwise pin
                // its bucket at the front for good. Best-effort: on a full
                // database the write is refused and the bucket stays put.
                if let Err(err) = redis::cmd("ZADD")
                    .arg("MSG_EXPIRY")
                    .arg("XX")
                    .arg(now_secs + EXPIRY_RETRY_SECS)
                    .arg(key)
                    .exec_async(&mut conn)
                    .await
                {
                    warn!("sweep_expired_messages couldn't defer bucket {key}: {err}");
                }
            } else {
                self.drop_empty_expiry_bucket(&mut conn, key, slot)
                    .await
                    .map_err(|err| {
                        MediatorError::database_from_redis(
                            error_codes::DB_OPERATION_ERROR,
                            "expiry".into(),
                            &err,
                            format!("sweep_expired_messages ZREM failed: {err}"),
                        )
                    })?;
            }
        }

        Ok(report)
    }
}

#[async_trait]
impl SessionStore for RedisStore {
    /// Sessions carry a Redis `EXPIRE`, so Redis reclaims them itself and
    /// there is nothing to sweep.
    async fn sweep_expired_sessions(
        &self,
        _now_secs: u64,
    ) -> Result<SessionSweepReport, MediatorError> {
        Ok(SessionSweepReport::default())
    }

    async fn put_session(&self, session: &Session, ttl: Duration) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        let sid = format!("SESSION:{}", session.session_id);
        let mut pipe = redis::pipe();
        pipe.atomic()
            .cmd("HSET")
            .arg(&sid)
            .arg("challenge")
            .arg(&session.challenge)
            .arg("state")
            .arg(session.state.to_string())
            .arg("did")
            .arg(&session.did);
        if let Some(hash) = &session.refresh_token_hash {
            pipe.cmd("HSET")
                .arg(&sid)
                .arg("refresh_token_hash")
                .arg(hash);
        }
        pipe.expire(&sid, ttl.as_secs() as i64)
            .exec_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::session_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    session.session_id.clone(),
                    &err,
                    format!("put_session failed: {err}"),
                )
            })?;
        Ok(())
    }

    async fn get_session(&self, session_id: &str, did: &str) -> Result<Session, MediatorError> {
        let session = self.get_session(session_id, did).await?;
        let refresh_token_hash = self.get_refresh_token_hash(session_id).await?;
        Ok(Session {
            refresh_token_hash,
            ..session
        })
    }

    /// Override the trait default with the legacy atomic RENAME path.
    ///
    /// The trait default reads via `get_session` then writes via
    /// `put_session`, which works but loses the original session's
    /// fields if the read fails (e.g., on schema drift). Redis can do
    /// this atomically with `RENAME` + a single `HSET` for the changed
    /// fields, preserving every field of the original session record
    /// without re-reading it. That's also exactly what the 0.13.x
    /// mediator did, so this keeps the wire-level Redis behaviour
    /// identical across the upgrade.
    async fn update_session_authenticated(
        &self,
        old_session_id: &str,
        new_session_id: &str,
        did: &str,
        refresh_token_hash: &str,
    ) -> Result<(), MediatorError> {
        let did_hash = crate::did_identity::did_hash(did);
        // Inherent method on RedisStore (in `database/session.rs`)
        // that issues RENAME + HSET in one pipelined transaction.
        self.update_session_authenticated(
            old_session_id,
            new_session_id,
            &did_hash,
            refresh_token_hash,
        )
        .await
    }

    /// Override the trait default to issue a targeted `HSET` instead
    /// of the read-modify-write pattern. The trait default calls
    /// `self.get_session(session_id, "")` (empty did) which:
    /// 1. Looks up `DID:<sha256("")>` for the role-type join — never
    ///    matches a real account, fires a `role_type missing`
    ///    warning, and returns Err.
    /// 2. The trait default's `unwrap_or_else` then substitutes a
    ///    `Session::default()` whose `state` is `Unknown`.
    /// 3. `put_session` writes the corrupt default back, so the
    ///    next read fails with `Unknown session state: (Unknown)`.
    /// Skip the round trip entirely — the inherent does a single
    /// `HSET refresh_token_hash`.
    async fn update_refresh_token_hash(
        &self,
        session_id: &str,
        refresh_token_hash: &str,
    ) -> Result<(), MediatorError> {
        // Inherent method on RedisStore (in `database/session.rs`).
        self.update_refresh_token_hash(session_id, refresh_token_hash)
            .await
    }

    /// Override the trait default to read the field directly via
    /// `HGET` instead of loading the whole session. Same reason as
    /// `update_refresh_token_hash` above: the trait default's
    /// `get_session(session_id, "")` fires a spurious
    /// `role_type missing` warning on every refresh check.
    async fn get_refresh_token_hash(
        &self,
        session_id: &str,
    ) -> Result<Option<String>, MediatorError> {
        // Inherent method on RedisStore (in `database/session.rs`).
        self.get_refresh_token_hash(session_id).await
    }

    /// Compare-and-swap in one Lua script (see the inherent method).
    async fn rotate_refresh_token_hash(
        &self,
        session_id: &str,
        presented_hash: &str,
        new_hash: &str,
    ) -> Result<RefreshRotation, MediatorError> {
        self.rotate_refresh_token_hash(session_id, presented_hash, new_hash)
            .await
    }

    async fn delete_session(&self, session_id: &str) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        let sid = format!("SESSION:{session_id}");
        redis::cmd("DEL")
            .arg(&sid)
            .exec_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::session_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    session_id.into(),
                    &err,
                    format!("delete_session failed: {err}"),
                )
            })?;
        Ok(())
    }
}

#[async_trait]
impl AccountStore for RedisStore {
    async fn account_update(
        &self,
        did_hash: &str,
        update: &AccountUpdate,
    ) -> Result<bool, MediatorError> {
        self.account_update(did_hash, update).await
    }

    async fn account_exists(&self, did_hash: &str) -> Result<bool, MediatorError> {
        self.account_exists(did_hash).await
    }

    async fn account_get(&self, did_hash: &str) -> Result<Option<Account>, MediatorError> {
        self.account_get(did_hash).await
    }

    async fn account_require_pq(&self, did_hash: &str) -> Result<bool, MediatorError> {
        self.account_require_pq(did_hash).await
    }

    async fn account_create(
        &self,
        did_hash: &str,
        acls: &MediatorACLSet,
        queue_limit: Option<u32>,
        require_pq: bool,
    ) -> Result<Option<Account>, MediatorError> {
        let Some(account) = self
            .account_create(did_hash, acls, queue_limit, require_pq)
            .await?
        else {
            return Ok(None);
        };
        // A fresh account starts with no activity. This also collects a record
        // that a message in flight wrote between a removal's existence check
        // and its `DEL` below.
        let mut conn = self.get_connection().await?;
        if let Err(e) = redis::cmd("DEL")
            .arg(self.keys().activity(did_hash))
            .arg(self.keys().stats(did_hash))
            .exec_async(&mut conn)
            .await
        {
            warn!(did = %crate::log_pseudonym::of_hash(did_hash), "account added, but its old activity or counters remain: {e}");
        }
        Ok(Some(account))
    }

    async fn account_remove(
        &self,
        session: &Session,
        did_hash: &str,
    ) -> Result<bool, MediatorError> {
        // Synthesize a legacy session — `account_remove` only reads
        // session_id from it for tracing context.
        let inner_session = Session {
            session_id: session.session_id.clone(),
            ..Default::default()
        };
        let removed = self.account_remove(&inner_session, did_hash).await?;
        if removed {
            let mut conn = self.get_connection().await?;
            if let Err(e) = redis::cmd("DEL")
                .arg(self.keys().activity(did_hash))
                .arg(self.keys().stats(did_hash))
                .exec_async(&mut conn)
                .await
            {
                warn!(did = %crate::log_pseudonym::of_hash(did_hash), "account removed, but not its activity or counters: {e}");
            }
            if let Err(e) = redis::cmd("HDEL")
                .arg("SCID_SOURCES")
                .arg(did_hash)
                .exec_async(&mut conn)
                .await
            {
                warn!(did = %crate::log_pseudonym::of_hash(did_hash), "account removed, but not its did:scid source record: {e}");
            }
            if let Err(e) = redis::cmd("HDEL")
                .arg(WAKE_HANDLES_KEY)
                .arg(did_hash)
                .exec_async(&mut conn)
                .await
            {
                warn!(did = %crate::log_pseudonym::of_hash(did_hash), "account removed, but not its wake handle: {e}");
            }
        }
        Ok(removed)
    }

    async fn account_list(
        &self,
        cursor: u32,
        limit: u32,
    ) -> Result<MediatorAccountList, MediatorError> {
        self.account_list(cursor, limit).await
    }

    async fn account_set_role(
        &self,
        did_hash: &str,
        account_type: &AccountType,
    ) -> Result<(), MediatorError> {
        // Update the role field. For admin-tier roles, ensure the DID
        // is in the ADMINS set; for Standard, remove it, in one atomic
        // operation.
        let mut conn = self.get_connection().await?;
        let key = self.keys().did(did_hash);
        let role_str: String = account_type.to_owned().into();

        // ROLE_TYPE alone grants admin rights (sessions read it), so it is
        // set last when promoting and first when demoting: a failure between
        // the steps never leaves more privilege than either end state.
        let mut role = redis::pipe();
        role.cmd("HSET").arg(&key).arg("ROLE_TYPE").arg(&role_str);
        let mut listed = redis::pipe();
        let steps = if account_type.is_admin() {
            listed.cmd("SADD").arg("ADMINS").arg(did_hash);
            vec![listed, role]
        } else {
            listed.cmd("SREM").arg("ADMINS").arg(did_hash);
            vec![role, listed]
        };
        self.exec_steps(&mut conn, steps).await.map_err(|err| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                did_hash.into(),
                &err,
                format!("account_set_role failed: {err}"),
            )
        })?;
        Ok(())
    }

    async fn account_change_queue_limits(
        &self,
        did_hash: &str,
        send_queue_limit: Option<i32>,
        receive_queue_limit: Option<i32>,
    ) -> Result<(), MediatorError> {
        self.account_change_queue_limits(did_hash, send_queue_limit, receive_queue_limit)
            .await
    }

    async fn setup_admin_account(
        &self,
        admin_did_hash: &str,
        admin_type: AccountType,
        acls: &MediatorACLSet,
    ) -> Result<(), MediatorError> {
        self.setup_admin_account(admin_did_hash, admin_type, acls)
            .await
    }

    async fn check_admin_account(&self, did_hash: &str) -> Result<bool, MediatorError> {
        self.check_admin_account(did_hash).await
    }

    async fn account_activity_record(
        &self,
        did_hash: &str,
        kind: ActivityKind,
        at: u64,
    ) -> Result<(), MediatorError> {
        let Some(field) = activity_field(kind) else {
            return Ok(());
        };
        // Only for an account that exists, so a removed account's record is
        // not written back by a message still in flight.
        let mut conn = self.get_connection().await?;
        redis::Script::new(
            "if redis.call('EXISTS', KEYS[1]) == 1 then \
               return redis.call('HSET', KEYS[2], ARGV[1], ARGV[2]) \
             end return 0",
        )
        .key(self.keys().did(did_hash))
        .key(self.keys().activity(did_hash))
        .arg(field)
        .arg(at)
        .invoke_async::<i64>(&mut conn)
        .await
        .map(|_| ())
        .map_err(|e| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                did_hash.into(),
                &e,
                format!("recording account activity: {e}"),
            )
        })
    }

    async fn account_activity(
        &self,
        did_hashes: &[String],
    ) -> Result<Vec<AccountActivity>, MediatorError> {
        if did_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.get_connection().await?;
        let mut pipe = redis::pipe();
        for hash in did_hashes {
            pipe.cmd("HMGET")
                .arg(self.keys().activity(hash))
                .arg(ACTIVITY_RECEIVED)
                .arg(ACTIVITY_AUTHENTICATED);
        }
        let rows: Vec<(Option<u64>, Option<u64>)> =
            self.query_each(&mut conn, pipe).await.map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("reading account activity: {e}"),
                )
            })?;
        Ok(rows
            .into_iter()
            .map(|(last_received, last_authenticated)| {
                let mut activity = AccountActivity::default();
                activity.last_received = last_received;
                activity.last_authenticated = last_authenticated;
                activity
            })
            .collect())
    }

    async fn account_stats_bump(
        &self,
        did_hash: &str,
        delta: AccountStatsDelta,
    ) -> Result<(), MediatorError> {
        // Only for an account that exists, and all of it in one round trip:
        // this runs on the message path.
        let Some((count, bytes, protocol)) = stats_fields(delta) else {
            return Ok(());
        };
        let mut conn = self.get_connection().await?;
        redis::Script::new(
            "if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end \
             redis.call('HINCRBY', KEYS[2], ARGV[1], 1) \
             redis.call('HINCRBY', KEYS[2], ARGV[2], ARGV[4]) \
             redis.call('HINCRBY', KEYS[2], ARGV[3], 1) \
             return 1",
        )
        .key(self.keys().did(did_hash))
        .key(self.keys().stats(did_hash))
        .arg(count)
        .arg(bytes)
        .arg(protocol)
        .arg(delta.bytes)
        .invoke_async::<i64>(&mut conn)
        .await
        .map(|_| ())
        .map_err(|e| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                did_hash.into(),
                &e,
                format!("counting a message against the account: {e}"),
            )
        })
    }

    async fn account_stats(
        &self,
        did_hashes: &[String],
    ) -> Result<Vec<AccountStats>, MediatorError> {
        if did_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.get_connection().await?;
        let mut pipe = redis::pipe();
        for hash in did_hashes {
            pipe.cmd("HGETALL").arg(self.keys().stats(hash));
        }
        let rows: Vec<HashMap<String, i64>> =
            self.query_each(&mut conn, pipe).await.map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("reading account stats: {e}"),
                )
            })?;
        Ok(rows.into_iter().map(stats_from_hash).collect())
    }
}

#[async_trait]
impl AclStore for RedisStore {
    async fn access_list_update(
        &self,
        access_list_limit: usize,
        did_hash: &str,
        update: &AccessListUpdate,
    ) -> Result<AccessListUpdateOutcome, MediatorError> {
        self.access_list_update(access_list_limit, did_hash, update)
            .await
    }

    async fn set_did_acl(
        &self,
        did_hash: &str,
        acls: &MediatorACLSet,
    ) -> Result<MediatorACLSet, MediatorError> {
        self.set_did_acl(did_hash, acls).await
    }

    async fn get_did_acl(&self, did_hash: &str) -> Result<Option<MediatorACLSet>, MediatorError> {
        self.get_did_acl(did_hash).await
    }

    async fn get_did_acls(
        &self,
        dids: &[String],
        mediator_acl_mode: AccessListModeType,
    ) -> Result<MediatorACLGetResponse, MediatorError> {
        self.get_did_acls(dids, mediator_acl_mode).await
    }

    async fn access_list_allowed(&self, to_hash: &str, from_hash: Option<&str>) -> bool {
        self.access_list_allowed(to_hash, from_hash).await
    }

    async fn delivery_decision(
        &self,
        to_hash: &str,
        from_hash: Option<&str>,
    ) -> Result<Option<DeliveryDecision>, MediatorError> {
        self.delivery_decision(to_hash, from_hash).await
    }

    async fn access_list_list(
        &self,
        did_hash: &str,
        cursor: u64,
    ) -> Result<MediatorAccessListListResponse, MediatorError> {
        self.access_list_list(did_hash, cursor).await
    }

    async fn access_list_add(
        &self,
        access_list_limit: usize,
        did_hash: &str,
        hashes: &[String],
    ) -> Result<MediatorAccessListAddResponse, MediatorError> {
        self.access_list_add(access_list_limit, did_hash, hashes)
            .await
    }

    async fn access_list_remove(
        &self,
        did_hash: &str,
        hashes: &[String],
    ) -> Result<usize, MediatorError> {
        self.access_list_remove(did_hash, hashes).await
    }

    async fn access_list_clear(&self, did_hash: &str) -> Result<(), MediatorError> {
        self.access_list_clear(did_hash).await
    }

    async fn access_list_get(
        &self,
        did_hash: &str,
        hashes: &[String],
    ) -> Result<MediatorAccessListGetResponse, MediatorError> {
        self.access_list_get(did_hash, hashes).await
    }
}

#[async_trait]
impl StatsStore for RedisStore {
    async fn get_global_stats(&self) -> Result<MetadataStats, MediatorError> {
        self.get_db_metadata().await
    }

    async fn stats_increment(&self, counter: StatCounter, by: i64) -> Result<(), MediatorError> {
        let field = stat_counter_redis_field(counter);
        let mut conn = self.get_connection().await?;
        redis::cmd("HINCRBY")
            .arg("GLOBAL")
            .arg(field)
            .arg(by)
            .exec_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "stats".into(),
                    &err,
                    format!("stats_increment({field}) failed: {err}"),
                )
            })?;
        Ok(())
    }
}

#[async_trait]
impl ForwardQueueStore for RedisStore {
    async fn forward_queue_enqueue(
        &self,
        entry: &ForwardQueueEntry,
        max_len: usize,
    ) -> Result<String, MediatorError> {
        self.forward_queue_enqueue_with_limit(entry, max_len).await
    }

    async fn forward_queue_len(&self) -> Result<usize, MediatorError> {
        self.get_forward_tasks_len().await
    }

    async fn forward_queue_read(
        &self,
        group_name: &str,
        consumer_name: &str,
        count: usize,
        block: Duration,
    ) -> Result<Vec<ForwardQueueEntry>, MediatorError> {
        // Create the consumer group on the first read, and again only when
        // a read finds it gone (NOGROUP: the stream was deleted or the
        // database flushed), rather than before every read.
        let known = self
            .forward_groups
            .lock()
            .map(|groups| groups.contains(group_name))
            .unwrap_or(false);
        if !known {
            self.forward_queue_ensure_group(group_name).await?;
            if let Ok(mut groups) = self.forward_groups.lock() {
                groups.insert(group_name.to_string());
            }
        }
        let block_ms = block.as_millis() as usize;
        let inner = match self
            .forward_queue_read(group_name, consumer_name, count, block_ms)
            .await
        {
            Err(err) if err.to_string().contains("NOGROUP") => {
                if let Ok(mut groups) = self.forward_groups.lock() {
                    groups.remove(group_name);
                }
                self.forward_queue_ensure_group(group_name).await?;
                if let Ok(mut groups) = self.forward_groups.lock() {
                    groups.insert(group_name.to_string());
                }
                self.forward_queue_read(group_name, consumer_name, count, block_ms)
                    .await?
            }
            other => other?,
        };
        Ok(inner)
    }

    async fn forward_queue_ack(
        &self,
        group_name: &str,
        stream_ids: &[&str],
    ) -> Result<(), MediatorError> {
        self.forward_queue_ack(group_name, stream_ids).await
    }

    async fn forward_queue_delete(&self, stream_ids: &[&str]) -> Result<(), MediatorError> {
        self.forward_queue_delete(stream_ids).await
    }

    async fn forward_queue_ack_and_delete(
        &self,
        group_name: &str,
        stream_ids: &[&str],
    ) -> Result<(), MediatorError> {
        self.forward_queue_ack_and_delete(group_name, stream_ids)
            .await
    }

    async fn forward_queue_prune_consumers(
        &self,
        group_name: &str,
        keep_consumer: &str,
        min_idle: Duration,
    ) -> Result<usize, MediatorError> {
        self.forward_queue_prune_consumers(group_name, keep_consumer, min_idle)
            .await
    }

    async fn forward_queue_autoclaim(
        &self,
        group_name: &str,
        consumer_name: &str,
        min_idle: Duration,
        count: usize,
        cursor: &str,
    ) -> Result<ForwardQueueClaimPage, MediatorError> {
        let (next, entries) = self
            .forward_queue_autoclaim(
                group_name,
                consumer_name,
                min_idle.as_millis() as u64,
                count,
                cursor,
            )
            .await?;
        Ok(ForwardQueueClaimPage {
            entries,
            next_cursor: (next != "0-0").then_some(next),
        })
    }

    async fn forward_queue_finish(
        &self,
        group_name: &str,
        consumer_name: &str,
        stream_id: &str,
        requeue: Option<&ForwardQueueEntry>,
    ) -> Result<bool, MediatorError> {
        self.forward_queue_finish(group_name, consumer_name, stream_id, requeue)
            .await
    }

    async fn forward_queue_refresh_claims(
        &self,
        group_name: &str,
        consumer_name: &str,
        stream_ids: &[&str],
    ) -> Result<Vec<String>, MediatorError> {
        self.forward_queue_refresh_claims(group_name, consumer_name, stream_ids)
            .await
    }
}

#[async_trait]
impl StreamingStore for RedisStore {
    async fn monitor_fanout_publish(
        &self,
        scope: &str,
        payload: &str,
    ) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("PUBLISH")
            .arg(monitor_fanout_channel(scope))
            .arg(payload)
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("monitor_fanout_publish: {e}"),
                )
            })
    }

    async fn monitor_fanout_subscribe(
        &self,
        scope: &str,
    ) -> Result<Option<broadcast::Receiver<String>>, MediatorError> {
        // As `mux_changes_subscribe`: one Redis subscription per process and
        // channel, retired when its connection drops.
        let channel = monitor_fanout_channel(scope);
        let mut channels = self.monitor_channels.lock().await;
        if let Some(sender) = channels.get(&channel) {
            return Ok(Some(sender.subscribe()));
        }
        let (sender, receiver) = broadcast::channel(MONITOR_FANOUT_CAPACITY);
        let mut pubsub = self.handler.get_pubsub_connection().await?;
        pubsub.subscribe(&channel).await.map_err(|err| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                &err,
                format!("monitor_fanout_subscribe SUBSCRIBE failed: {err}"),
            )
        })?;
        debug!("RedisStore: opened pubsub bridge for channel {channel}");

        let inner_sender = sender.clone();
        let bridge_channels = self.monitor_channels.clone();
        let bridge_channel = channel.clone();
        tokio::spawn(async move {
            let mut stream = pubsub.on_message();
            while let Some(msg) = stream.next().await {
                match msg.get_payload::<String>() {
                    Ok(payload) => {
                        let _ = inner_sender.send(payload);
                    }
                    Err(e) => warn!("RedisStore monitor fan-out bridge: unreadable payload: {e}"),
                }
            }
            retire_bridge(&bridge_channels, &bridge_channel, &inner_sender).await;
            drop(inner_sender);
            warn!(
                "RedisStore monitor fan-out bridge lost its connection; subscribers will resubscribe"
            );
        });

        channels.insert(channel, sender);
        Ok(Some(receiver))
    }

    async fn streaming_clean_start(&self, mediator_uuid: &str) -> Result<(), MediatorError> {
        self.streaming_clean_start(mediator_uuid).await
    }

    async fn streaming_set_state(
        &self,
        did_hash: &str,
        mediator_uuid: &str,
        state: StreamingClientState,
    ) -> Result<(), MediatorError> {
        // Through the same scripts as `streaming_claim`/`streaming_release`, so
        // a write here keeps the owner's kind and the cross-instance rules: a
        // direct registration that takes the DID.
        use crate::store::redis::database::Database;
        use crate::store::{StreamingKind, StreamingWrite};
        match state {
            StreamingClientState::Registered | StreamingClientState::Live => {
                Database::streaming_claim(
                    self,
                    did_hash,
                    mediator_uuid,
                    state == StreamingClientState::Live,
                    StreamingKind::Direct,
                    StreamingWrite::Claim,
                )
                .await
                .map(|_| ())
            }
            StreamingClientState::Deregistered => {
                Database::streaming_release(self, did_hash, mediator_uuid)
                    .await
                    .map(|_| ())
            }
        }
    }

    async fn streaming_claim(
        &self,
        did_hash: &str,
        mediator_uuid: &str,
        live: bool,
        kind: crate::store::StreamingKind,
        write: crate::store::StreamingWrite,
    ) -> Result<crate::store::StreamingClaim, MediatorError> {
        crate::store::redis::database::Database::streaming_claim(
            self,
            did_hash,
            mediator_uuid,
            live,
            kind,
            write,
        )
        .await
    }

    async fn streaming_release(
        &self,
        did_hash: &str,
        mediator_uuid: &str,
    ) -> Result<bool, MediatorError> {
        crate::store::redis::database::Database::streaming_release(self, did_hash, mediator_uuid)
            .await
    }

    async fn streaming_is_client_live(
        &self,
        did_hash: &str,
        force_delivery: bool,
    ) -> Option<String> {
        self.streaming_is_client_live(did_hash, force_delivery)
            .await
    }

    async fn streaming_owners(
        &self,
        did_hashes: &[String],
    ) -> Result<Vec<Option<String>>, MediatorError> {
        crate::store::redis::database::Database::streaming_owners(self, did_hashes).await
    }

    async fn streaming_heartbeat(
        &self,
        mediator_uuid: &str,
        lifetime: std::time::Duration,
        prune_after: std::time::Duration,
    ) -> Result<bool, MediatorError> {
        crate::store::redis::database::Database::streaming_heartbeat(
            self,
            mediator_uuid,
            lifetime,
            prune_after,
        )
        .await
    }

    async fn streaming_dead_instances(
        &self,
        mediator_uuids: &[String],
    ) -> Result<Vec<bool>, MediatorError> {
        crate::store::redis::database::Database::streaming_dead_instances(self, mediator_uuids)
            .await
    }

    async fn streaming_evict(
        &self,
        did_hash: &str,
        dead_uuid: &str,
    ) -> Result<bool, MediatorError> {
        crate::store::redis::database::Database::streaming_evict(self, did_hash, dead_uuid).await
    }

    async fn streaming_mux_owned(&self, did_hashes: &[String]) -> Result<Vec<bool>, MediatorError> {
        crate::store::redis::database::Database::streaming_mux_owned(self, did_hashes).await
    }

    async fn streaming_publish_message(
        &self,
        did_hash: &str,
        mediator_uuid: &str,
        message: &str,
        force_delivery: bool,
    ) -> Result<(), MediatorError> {
        self.streaming_publish_message(did_hash, mediator_uuid, message, force_delivery)
            .await
    }

    async fn streaming_publish_stored(
        &self,
        did_hash: &str,
        mediator_uuid: &str,
        message: &str,
        force_delivery: bool,
        stored: StoredMessageRef,
    ) -> Result<(), MediatorError> {
        self.publish_record(
            did_hash,
            mediator_uuid,
            message,
            force_delivery,
            false,
            Some(stored),
        )
        .await
    }

    async fn streaming_publish_verbatim(
        &self,
        did_hash: &str,
        mediator_uuid: &str,
        message: &str,
    ) -> Result<(), MediatorError> {
        self.publish_record(did_hash, mediator_uuid, message, true, true, None)
            .await
    }

    async fn streaming_subscribe(
        &self,
        mediator_uuid: &str,
    ) -> Result<broadcast::Receiver<PubSubRecord>, MediatorError> {
        let mut channels = self.broadcast_channels.lock().await;
        if let Some(sender) = channels.get(mediator_uuid) {
            return Ok(sender.subscribe());
        }

        // First subscriber for this UUID — open a Redis pubsub
        // connection and bridge incoming messages into a broadcast
        // channel. The bridge task lives until the underlying pubsub
        // connection drops or the broadcast Sender is removed.
        let (sender, receiver) = broadcast::channel(self.pubsub_capacity);
        let mut pubsub = self.handler.get_pubsub_connection().await?;
        let channel_name = format!("CHANNEL:{mediator_uuid}");
        pubsub.subscribe(&channel_name).await.map_err(|err| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                mediator_uuid.into(),
                &err,
                format!("streaming_subscribe SUBSCRIBE failed: {err}"),
            )
        })?;
        debug!(
            "RedisStore: opened pubsub bridge for channel {}",
            channel_name
        );

        let inner_sender = sender.clone();
        let task_uuid = mediator_uuid.to_string();
        let bridge_channels = self.broadcast_channels.clone();
        tokio::spawn(async move {
            let mut stream = pubsub.on_message();
            while let Some(msg) = stream.next().await {
                match msg.get_payload::<String>() {
                    Ok(payload) => match serde_json::from_str::<PubSubRecord>(&payload) {
                        Ok(record) => {
                            // Ignore send errors — no current
                            // subscribers is acceptable.
                            let _ = inner_sender.send(record);
                        }
                        Err(e) => warn!(
                            "RedisStore pubsub bridge ({}): malformed payload: {}",
                            task_uuid, e
                        ),
                    },
                    Err(e) => warn!(
                        "RedisStore pubsub bridge ({}): payload decode failed: {}",
                        task_uuid, e
                    ),
                }
            }
            // The pubsub connection dropped (e.g. Redis restarted). The
            // map's Sender would otherwise keep the channel open forever,
            // so subscribers would never see Closed and never resubscribe,
            // and the next streaming_subscribe would hand back this dead
            // channel. Retire it so both paths open a fresh bridge.
            retire_bridge(&bridge_channels, &task_uuid, &inner_sender).await;
            drop(inner_sender);
            warn!(
                "RedisStore pubsub bridge ({}) lost its connection; subscribers will resubscribe",
                task_uuid
            );
        });

        channels.insert(mediator_uuid.to_string(), sender);
        Ok(receiver)
    }
}

#[async_trait]
impl MuxStore for RedisStore {
    fn supports_mux(&self) -> bool {
        true
    }

    async fn mux_record_get(
        &self,
        did_hash: &str,
    ) -> Result<Option<crate::store::mux::MuxDidRecord>, MediatorError> {
        let mut conn = self.get_connection().await?;
        let raw: Option<String> = redis::cmd("HGET")
            .arg(self.keys().mux_record(did_hash))
            .arg("r")
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("mux_record_get: {e}"),
                )
            })?;
        raw.map(|r| {
            serde_json::from_str(&r).map_err(|e| {
                MediatorError::InternalError(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    format!("mux record decode: {e}"),
                )
            })
        })
        .transpose()
    }

    async fn mux_record_cas(
        &self,
        did_hash: &str,
        expected_version: Option<u64>,
        new: Option<&crate::store::mux::MuxDidRecord>,
        index: &crate::store::mux::MuxIndexDelta,
    ) -> Result<bool, MediatorError> {
        // One script, so the version check, the record write and every
        // principal-index update happen as a single atomic step on the server
        // — and on every mediator instance sharing this Redis.
        //
        // KEYS[1] = record; KEYS[2 .. 1+n_add] = indexes to add to;
        // the rest = indexes to remove from.
        // ARGV = expected version ('' = must not exist), new version,
        // record JSON ('' = delete), n_add, member did_hash.
        const SCRIPT: &str = "\
            local cur = redis.call('HGET', KEYS[1], 'v') \
            if cur == false then cur = '' end \
            if cur ~= ARGV[1] then return 0 end \
            if ARGV[3] == '' then redis.call('DEL', KEYS[1]) \
            else redis.call('HSET', KEYS[1], 'v', ARGV[2], 'r', ARGV[3]) end \
            local n_add = tonumber(ARGV[4]) \
            for i = 2, #KEYS do \
              if i <= 1 + n_add then redis.call('ZADD', KEYS[i], 0, ARGV[5]) \
              else redis.call('ZREM', KEYS[i], ARGV[5]) end \
            end \
            return 1";

        let record = match new {
            Some(rec) => serde_json::to_string(rec).map_err(|e| {
                MediatorError::InternalError(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    format!("mux record encode: {e}"),
                )
            })?,
            None => String::new(),
        };
        let new_version = new.map(|r| r.version.to_string()).unwrap_or_default();

        let script = redis::Script::new(SCRIPT);
        let mut inv = script.key(self.keys().mux_record(did_hash));
        for p in index.add.iter().chain(index.remove.iter()) {
            inv.key(self.keys().mux_principal(p));
        }
        inv.arg(expected_version.map(|v| v.to_string()).unwrap_or_default())
            .arg(new_version)
            .arg(record)
            .arg(index.add.len())
            .arg(did_hash);

        let mut conn = self.get_connection().await?;
        let won: i64 = inv.invoke_async(&mut conn).await.map_err(|e| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                &e,
                format!("mux_record_cas: {e}"),
            )
        })?;
        Ok(won == 1)
    }

    async fn mux_principal_dids(
        &self,
        principal_hash: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<String>, MediatorError> {
        let min = match after {
            Some(a) => format!("({a}"),
            None => "-".to_string(),
        };
        let mut conn = self.get_connection().await?;
        redis::cmd("ZRANGEBYLEX")
            .arg(self.keys().mux_principal(principal_hash))
            .arg(min)
            .arg("+")
            .arg("LIMIT")
            .arg(0)
            .arg(limit)
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("mux_principal_dids: {e}"),
                )
            })
    }

    async fn mux_principal_count(&self, principal_hash: &str) -> Result<usize, MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("ZCARD")
            .arg(self.keys().mux_principal(principal_hash))
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("mux_principal_count: {e}"),
                )
            })
    }

    async fn mux_changes_publish(
        &self,
        record: &mux::MuxChangeRecord,
    ) -> Result<(), MediatorError> {
        let payload = serde_json::to_string(record).map_err(|e| {
            MediatorError::InternalError(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                format!("mux_changes_publish: {e}"),
            )
        })?;
        let mut conn = self.get_connection().await?;
        redis::cmd("PUBLISH")
            .arg(MUX_CHANGES_CHANNEL)
            .arg(payload)
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("mux_changes_publish: {e}"),
                )
            })
    }

    async fn mux_changes_subscribe(
        &self,
    ) -> Result<Option<broadcast::Receiver<mux::MuxChangeRecord>>, MediatorError> {
        // Same shape as `streaming_subscribe`: one Redis subscription per
        // process, fanned out through a broadcast channel, and retired when
        // the pub/sub connection drops so subscribers see `Closed`.
        let mut channels = self.mux_channels.lock().await;
        if let Some(sender) = channels.get(MUX_CHANGES_CHANNEL) {
            return Ok(Some(sender.subscribe()));
        }
        let (sender, receiver) = broadcast::channel(MUX_CHANGES_CAPACITY);
        let mut pubsub = self.handler.get_pubsub_connection().await?;
        pubsub.subscribe(MUX_CHANGES_CHANNEL).await.map_err(|err| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                &err,
                format!("mux_changes_subscribe SUBSCRIBE failed: {err}"),
            )
        })?;
        debug!("RedisStore: opened pubsub bridge for channel {MUX_CHANGES_CHANNEL}");

        let inner_sender = sender.clone();
        let bridge_channels = self.mux_channels.clone();
        tokio::spawn(async move {
            let mut stream = pubsub.on_message();
            while let Some(msg) = stream.next().await {
                match msg
                    .get_payload::<String>()
                    .map_err(|e| e.to_string())
                    .and_then(|p| {
                        serde_json::from_str::<mux::MuxChangeRecord>(&p).map_err(|e| e.to_string())
                    }) {
                    // No subscriber right now is fine.
                    Ok(record) => {
                        let _ = inner_sender.send(record);
                    }
                    Err(e) => warn!("RedisStore mux change bridge: malformed payload: {e}"),
                }
            }
            retire_bridge(&bridge_channels, MUX_CHANGES_CHANNEL, &inner_sender).await;
            drop(inner_sender);
            warn!("RedisStore mux change bridge lost its connection; subscribers will resubscribe");
        });

        channels.insert(MUX_CHANGES_CHANNEL.to_string(), sender);
        Ok(Some(receiver))
    }
}

#[async_trait]
impl V1RoutingKeyStore for RedisStore {
    fn supports_v1_routing_keys(&self) -> bool {
        true
    }

    async fn v1_routing_key_bind(&self, verkey: &str, did_hash: &str) -> Result<(), MediatorError> {
        self.v1_routing_key_bind(verkey, did_hash).await
    }

    async fn v1_routing_key_lookup(&self, verkey: &str) -> Result<Option<String>, MediatorError> {
        self.v1_routing_key_lookup(verkey).await
    }

    async fn v1_routing_key_unbind(&self, verkey: &str) -> Result<bool, MediatorError> {
        self.v1_routing_key_unbind(verkey).await
    }

    async fn v1_routing_key_unbind_if_owner(
        &self,
        verkey: &str,
        did: &str,
    ) -> Result<bool, MediatorError> {
        self.v1_routing_key_unbind_if_owner(verkey, did).await
    }

    async fn v1_routing_keys_for(&self, did_hash: &str) -> Result<Vec<String>, MediatorError> {
        self.v1_routing_keys_for(did_hash).await
    }
}

#[async_trait]
impl AuditStore for RedisStore {
    async fn audit_log_record(&self, entry: &AuditLogEntry) -> Result<(), MediatorError> {
        self.audit_log_record(entry).await
    }

    async fn audit_log_list(
        &self,
        cursor: u32,
        limit: u32,
    ) -> Result<MediatorAuditLogList, MediatorError> {
        self.audit_log_list(cursor, limit).await
    }
}

#[async_trait]
impl AuxiliaryStore for RedisStore {
    /// Claims carry a Redis expiry at their `retain_until`, so Redis drops
    /// them itself and there is nothing to sweep.
    async fn sweep_expired_trust_task_claims(&self, _now: u64) -> Result<usize, MediatorError> {
        Ok(0)
    }

    async fn trust_task_claim(
        &self,
        key: &str,
        digest: &str,
        retain_until: u64,
        now: u64,
    ) -> Result<TrustTaskClaim, MediatorError> {
        let _ = now; // Redis expires the key itself at `retain_until`.
        let redis_key = format!("TRUST_TASK_CLAIM:{key}");
        let mut conn = self.get_connection().await?;
        let db_err = |op: &str, err: redis::RedisError| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                &err,
                format!("trust_task_claim {op}: {err}"),
            )
        };

        // SET NX is the atomic check-and-record: exactly one caller across all
        // instances sharing this Redis wins the first claim.
        let set: Option<String> = redis::cmd("SET")
            .arg(&redis_key)
            .arg(digest)
            .arg("NX")
            .arg("EXAT")
            .arg(retain_until)
            .query_async(&mut conn)
            .await
            .map_err(|e| db_err("SET", e))?;
        if set.is_some() {
            return Ok(TrustTaskClaim::Fresh);
        }

        let recorded: Option<String> = redis::cmd("GET")
            .arg(&redis_key)
            .query_async(&mut conn)
            .await
            .map_err(|e| db_err("GET", e))?;
        Ok(match recorded {
            Some(recorded) if recorded == digest => TrustTaskClaim::Duplicate,
            Some(_) => TrustTaskClaim::Conflict,
            // Expired between the SET and the GET: the record is gone, so this
            // is a first sight after all. Try once more to record it.
            None => {
                let set: Option<String> = redis::cmd("SET")
                    .arg(&redis_key)
                    .arg(digest)
                    .arg("NX")
                    .arg("EXAT")
                    .arg(retain_until)
                    .query_async(&mut conn)
                    .await
                    .map_err(|e| db_err("SET", e))?;
                if set.is_some() {
                    TrustTaskClaim::Fresh
                } else {
                    TrustTaskClaim::Conflict
                }
            }
        })
    }

    async fn scid_source_put(&self, did_hash: &str, record: &str) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        let _: () = redis::cmd("HSET")
            .arg("SCID_SOURCES")
            .arg(did_hash)
            .arg(record)
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("scid_source_put: {e}"),
                )
            })?;
        Ok(())
    }

    async fn scid_source_list(&self) -> Result<Vec<String>, MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("HVALS")
            .arg("SCID_SOURCES")
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("scid_source_list: {e}"),
                )
            })
    }

    async fn wake_handle_set(
        &self,
        did_hash: &str,
        record: Option<&str>,
    ) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        let cmd = match record {
            Some(record) => {
                let mut cmd = redis::cmd("HSET");
                cmd.arg(WAKE_HANDLES_KEY).arg(did_hash).arg(record);
                cmd
            }
            None => {
                let mut cmd = redis::cmd("HDEL");
                cmd.arg(WAKE_HANDLES_KEY).arg(did_hash);
                cmd
            }
        };
        cmd.exec_async(&mut conn).await.map_err(|e| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                &e,
                format!("wake_handle_set: {e}"),
            )
        })
    }

    async fn wake_handle_get(&self, did_hash: &str) -> Result<Option<String>, MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("HGET")
            .arg(WAKE_HANDLES_KEY)
            .arg(did_hash)
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("wake_handle_get: {e}"),
                )
            })
    }

    async fn tsp_relationship_get(
        &self,
        our_vid: &str,
        their_vid: &str,
    ) -> Result<Option<TspRelationshipRecord>, MediatorError> {
        let mut conn = self.get_connection().await?;
        let value: Option<String> = redis::cmd("HGET")
            .arg(TSP_RELATIONSHIPS_KEY)
            .arg(tsp_relationship_key(our_vid, their_vid))
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("tsp_relationship_get: {e}"),
                )
            })?;
        value
            .map(|v| serde_json::from_str(&v))
            .transpose()
            .map_err(|e| {
                MediatorError::DatabaseError(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    format!("tsp_relationship_get: undecodable record: {e}"),
                )
            })
    }

    async fn tsp_relationship_put(
        &self,
        our_vid: &str,
        their_vid: &str,
        record: &TspRelationshipRecord,
    ) -> Result<(), MediatorError> {
        let value = serde_json::to_string(record).map_err(|e| {
            MediatorError::DatabaseError(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                format!("tsp_relationship_put: {e}"),
            )
        })?;
        let mut conn = self.get_connection().await?;
        redis::cmd("HSET")
            .arg(TSP_RELATIONSHIPS_KEY)
            .arg(tsp_relationship_key(our_vid, their_vid))
            .arg(value)
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("tsp_relationship_put: {e}"),
                )
            })
    }

    async fn tsp_relationship_remove(
        &self,
        our_vid: &str,
        their_vid: &str,
    ) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("HDEL")
            .arg(TSP_RELATIONSHIPS_KEY)
            .arg(tsp_relationship_key(our_vid, their_vid))
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("tsp_relationship_remove: {e}"),
                )
            })
    }

    async fn oob_discovery_store(
        &self,
        did_hash: &str,
        invite_b64: &str,
        expires_at: u64,
    ) -> Result<String, MediatorError> {
        // The legacy `oob_discovery_store` takes a `Message` and an
        // `oob_invite_ttl`, then computes the absolute expiry inside.
        // The trait already takes the absolute `expires_at`, so we
        // call the underlying Redis ops directly here.
        use sha256::digest;

        let invite_hash = digest(invite_b64);
        let key = format!("OOB_INVITES:{invite_hash}");
        let mut conn = self.get_connection().await?;

        let mut invite = redis::pipe();
        invite
            .cmd("HMSET")
            .arg(&key)
            .arg("INVITE")
            .arg(invite_b64)
            .arg("DID")
            .arg(did_hash)
            .cmd("EXPIREAT")
            .arg(&key)
            .arg(expires_at);
        let mut counted = redis::pipe();
        counted
            .cmd("HINCRBY")
            .arg("GLOBAL")
            .arg("OOB_INVITES_CREATED")
            .arg(1);

        self.exec_steps(&mut conn, vec![invite, counted])
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    did_hash.into(),
                    &err,
                    format!("oob_discovery_store failed: {err}"),
                )
            })?;

        Ok(invite_hash)
    }

    async fn oob_discovery_get(
        &self,
        oob_id: &str,
    ) -> Result<Option<(String, String)>, MediatorError> {
        let key = format!("OOB_INVITES:{oob_id}");
        let mut conn = self.get_connection().await?;
        let result: Vec<Option<String>> = redis::cmd("HMGET")
            .arg(&key)
            .arg("INVITE")
            .arg("DID")
            .query_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    oob_id.into(),
                    &err,
                    format!("oob_discovery_get failed: {err}"),
                )
            })?;
        let (invite, did_hash) = match result.as_slice() {
            [Some(i), Some(d)] => (i.clone(), d.clone()),
            _ => return Ok(None),
        };
        // Best-effort stats bump: don't fail the request if the counter update fails.
        let _ = redis::cmd("HINCRBY")
            .arg("GLOBAL")
            .arg("OOB_INVITES_CLAIMED")
            .arg(1)
            .exec_async(&mut conn)
            .await;
        Ok(Some((invite, did_hash)))
    }

    async fn oob_discovery_delete(&self, oob_id: &str) -> Result<bool, MediatorError> {
        let key = format!("OOB_INVITES:{oob_id}");
        let mut conn = self.get_connection().await?;
        let deleted: i64 = redis::cmd("DEL")
            .arg(&key)
            .query_async(&mut conn)
            .await
            .map_err(|err| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    oob_id.into(),
                    &err,
                    format!("oob_discovery_delete failed: {err}"),
                )
            })?;
        Ok(deleted > 0)
    }

    async fn config_overrides_get(&self) -> Result<Option<String>, MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("GET")
            .arg(CONFIG_OVERRIDES_KEY)
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("reading configuration overrides: {e}"),
                )
            })
    }

    async fn config_overrides_set(&self, overrides: &str) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("SET")
            .arg(CONFIG_OVERRIDES_KEY)
            .arg(overrides)
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("storing configuration overrides: {e}"),
                )
            })
    }

    async fn did_record_set(&self, did_hash: &str, did: &str) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("HSET")
            .arg(DID_RECORDS_KEY)
            .arg(did_hash)
            .arg(did)
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("storing a DID record: {e}"),
                )
            })
    }

    async fn did_records_get(
        &self,
        did_hashes: &[String],
    ) -> Result<HashMap<String, String>, MediatorError> {
        if did_hashes.is_empty() {
            return Ok(HashMap::new());
        }
        let mut conn = self.get_connection().await?;
        let dids: Vec<Option<String>> = redis::cmd("HMGET")
            .arg(DID_RECORDS_KEY)
            .arg(did_hashes)
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("reading DID records: {e}"),
                )
            })?;
        Ok(did_hashes
            .iter()
            .zip(dids)
            .filter_map(|(hash, did)| did.map(|did| (hash.clone(), did)))
            .collect())
    }

    async fn did_records_clear(&self) -> Result<usize, MediatorError> {
        let mut conn = self.get_connection().await?;
        let err = |e: redis::RedisError| {
            MediatorError::database_from_redis(
                error_codes::DB_OPERATION_ERROR,
                "NA".into(),
                &e,
                format!("removing DID records: {e}"),
            )
        };
        let count: usize = redis::cmd("HLEN")
            .arg(DID_RECORDS_KEY)
            .query_async(&mut conn)
            .await
            .map_err(err)?;
        redis::cmd("DEL")
            .arg(DID_RECORDS_KEY)
            .exec_async(&mut conn)
            .await
            .map_err(err)?;
        Ok(count)
    }

    async fn did_privacy_mode_get(&self) -> Result<Option<String>, MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("GET")
            .arg(DID_PRIVACY_MODE_KEY)
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("reading the stored DID privacy mode: {e}"),
                )
            })
    }

    async fn did_privacy_mode_set(&self, mode: &str) -> Result<(), MediatorError> {
        let mut conn = self.get_connection().await?;
        redis::cmd("SET")
            .arg(DID_PRIVACY_MODE_KEY)
            .arg(mode)
            .exec_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("storing the DID privacy mode: {e}"),
                )
            })
    }

    async fn log_pseudonym_key(&self, candidate: &str) -> Result<String, MediatorError> {
        let mut conn = self.get_connection().await?;
        // `SET NX GET` (Redis 7): one round trip, and the first instance to
        // ask decides the key for every other one.
        let existing: Option<String> = redis::cmd("SET")
            .arg(LOG_PSEUDONYM_KEY)
            .arg(candidate)
            .arg("NX")
            .arg("GET")
            .query_async(&mut conn)
            .await
            .map_err(|e| {
                MediatorError::database_from_redis(
                    error_codes::DB_OPERATION_ERROR,
                    "NA".into(),
                    &e,
                    format!("reading or creating the log pseudonym key: {e}"),
                )
            })?;
        Ok(existing.unwrap_or_else(|| candidate.to_string()))
    }
}

/// Remove expiry bucket KEYS[2] from the index KEYS[1] only if it is empty:
/// a store may have added a message to it since the sweeper last scanned it,
/// and unlisting the bucket then would leave that message with no expiry.
/// Single-node only (the two keys are in different slots in cluster mode).
static DROP_EMPTY_BUCKET: std::sync::LazyLock<redis::Script> = std::sync::LazyLock::new(|| {
    redis::Script::new(
        r#"
if redis.call('SCARD', KEYS[2]) == 0 then
  return redis.call('ZREM', KEYS[1], KEYS[2])
end
return 0
"#,
    )
});

impl RedisStore {
    /// Unlist the swept expiry bucket `key` from `MSG_EXPIRY`, unless a
    /// message was added to it meanwhile. Single-node: one script. Cluster
    /// mode cannot run one script over both keys, so it unlists the bucket
    /// and then lists it again (at its own time `slot`) if it is not empty;
    /// a store adds to the index before the bucket, so a store between the
    /// two steps either lists the bucket again itself or is seen here.
    async fn drop_empty_expiry_bucket(
        &self,
        conn: &mut RedisConnection,
        key: &str,
        slot: Option<u64>,
    ) -> redis::RedisResult<()> {
        if !self.keys().cluster_mode() {
            return DROP_EMPTY_BUCKET
                .key("MSG_EXPIRY")
                .key(key)
                .invoke_async::<i64>(conn)
                .await
                .map(|_| ());
        }
        redis::cmd("ZREM")
            .arg("MSG_EXPIRY")
            .arg(key)
            .exec_async(conn)
            .await?;
        let left: i64 = redis::cmd("SCARD").arg(key).query_async(conn).await?;
        if left > 0 {
            redis::cmd("ZADD")
                .arg("MSG_EXPIRY")
                .arg("NX")
                .arg(slot.unwrap_or(0))
                .arg(key)
                .exec_async(conn)
                .await?;
        }
        Ok(())
    }
}

/// What happened to one expiry-bucket member.
enum ExpireOutcome {
    Expired,
    Gone,
    Failed,
}

impl RedisStore {
    /// Expire the record a bucket member names, if it is due at `slot`.
    async fn expire_member(
        &self,
        mut conn: RedisConnection,
        member: &str,
        admin_did_hash: &str,
        slot: Option<u64>,
        on_expired: Option<crate::store::OnExpired<'_>>,
    ) -> ExpireOutcome {
        // `<id>:<to>` names one recipient's record. A bare `<id>` is a
        // legacy per-id record, named by its own TO.
        let (msg_id, to) = Keys::parse_record_member(member);
        let to = match to {
            Some(to) => Some(to.to_string()),
            None => redis::cmd("HGET")
                .arg(self.keys().msg_meta(msg_id, None))
                .arg("TO")
                .query_async::<Option<String>>(&mut conn)
                .await
                .unwrap_or(None),
        };
        let Some(to) = to else {
            return ExpireOutcome::Gone;
        };
        let meta = match on_expired {
            Some(_) => MessageStore::get_message_metadata(self, &to, msg_id)
                .await
                .ok(),
            None => None,
        };
        // Only if this entry is still the record's expiry: an entry left by
        // a deadline the record no longer has is answered as not found and
        // dropped, sparing the record.
        match self
            .handler
            .delete_message(
                None,
                admin_did_hash,
                msg_id,
                MessageScope::Recipient(&to),
                Some(admin_did_hash),
                slot,
            )
            .await
        {
            Ok(_) => {
                if let (Some(observe), Some(meta)) = (on_expired, &meta) {
                    observe(msg_id, meta);
                }
                ExpireOutcome::Expired
            }
            Err(err) if ops::is_delete_not_found(&err) => ExpireOutcome::Gone,
            Err(err) => {
                warn!("Couldn't expire message {member}, retrying next sweep: {err}");
                ExpireOutcome::Failed
            }
        }
    }
}

// `oob_expires_at` / `encode_oob_invite` moved up to `crate::store`
// so non-Redis builds can call them too.

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retiring_a_dead_bridge_closes_its_subscribers() {
        let channels = Mutex::new(HashMap::new());
        let (sender, mut rx) = broadcast::channel::<u32>(4);
        let bridge = sender.clone();
        channels.lock().await.insert("m".to_string(), sender);

        retire_bridge(&channels, "m", &bridge).await;
        drop(bridge);

        assert!(channels.lock().await.get("m").is_none());
        assert_eq!(rx.recv().await, Err(broadcast::error::RecvError::Closed));
    }

    #[tokio::test]
    async fn retiring_leaves_a_newer_bridge_in_place() {
        let channels = Mutex::new(HashMap::new());
        let (old, _) = broadcast::channel::<u32>(4);
        let (newer, _) = broadcast::channel::<u32>(4);
        channels.lock().await.insert("m".to_string(), newer.clone());

        retire_bridge(&channels, "m", &old).await;

        assert!(channels.lock().await.get("m").unwrap().same_channel(&newer));
    }
}
