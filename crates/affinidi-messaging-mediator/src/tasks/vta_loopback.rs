//! The VTA refresh for a VTA that is a local account of this mediator
//! (affinidi-messaging-mediator#438).
//!
//! When the VTA's DIDComm or TSP service routes through this mediator, an
//! ordinary refresh would open a client websocket back into this same mediator
//! (or fall back to REST, which the VTA refuses for `vta/contexts/secrets`: it
//! releases private keys, so it needs a channel that is confidential end to
//! end). Instead the refresh carries the Trust Task itself:
//!
//! 1. it signs the `vta/contexts/secrets` request as the mediator's VTA
//!    credential ([`DetachedTrustTasks`]);
//! 2. packs it end to end for the VTA — DIDComm authcrypt from the credential's
//!    DID, or a TSP message sealed to the VTA's VID (after a relationship
//!    invite the first time);
//! 3. stores it straight in the VTA's queue, through the path that notifies a
//!    live connection;
//! 4. reads the reply from the credential DID's own queue, taking only the
//!    message that answers this request (DIDComm `thid`, or the Trust Task
//!    `threadId` inside a TSP message from the VTA), which it deletes; every
//!    other message there is left alone;
//! 5. opens the reply with the credential's key and verifies it as a connected
//!    client would: signed by the VTA, answering this request.
//!
//! No socket and no REST call is made, so the mediator never dials itself.

use std::collections::HashSet;
use std::time::Duration;

use affinidi_did_common::Document;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_mediator_common::did_identity::did_hash;
#[cfg(feature = "tsp")]
use affinidi_messaging_mediator_common::store::TspRelationshipRecord;
use affinidi_messaging_mediator_common::store::prelude::*;
use affinidi_messaging_mediator_common::store::types::{DeletionAuthority, MessageScope};
use affinidi_messaging_mediator_common::types::messages::Folder;
use affinidi_secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
use async_trait::async_trait;
use tracing::{debug, info, warn};
use vta_sdk::client::ClientIdentity;
use vta_sdk::client::detached::{DetachedRequest, DetachedTrustTasks};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_secrets::DidSecretsBundle;

use crate::SharedData;
use crate::common::vta_reply_account::{ReplyAccount, ensure_vta_reply_account};
use crate::common::vta_routes::VtaRoutes;

/// The DIDComm binding's envelope type for a Trust Task
/// (<https://trusttasks.org/binding/didcomm/0.1>): the body is the document.
#[cfg(feature = "didcomm")]
pub(crate) const TRUST_TASK_ENVELOPE_TYPE: &str =
    "https://trusttasks.org/binding/didcomm/0.1/envelope";

/// How long a loopback refresh waits for the VTA's reply.
pub(crate) const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// How often the credential DID's queue is read while waiting.
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// The most messages read from the queue per poll.
const SCAN_LIMIT: u32 = 500;

/// How far before now the reply window opens (see [`ReplyWindow`]).
#[cfg(feature = "didcomm")]
const CLOCK_MARGIN: Duration = Duration::from_secs(300);

/// The transport a loopback refresh packs its request for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoopbackTransport {
    /// DIDComm authcrypt, from the credential's DID to the VTA.
    #[cfg(feature = "didcomm")]
    DidComm,
    /// A TSP message sealed to the VTA's VID.
    #[cfg(feature = "tsp")]
    Tsp,
}

impl LoopbackTransport {
    /// The `via` of the refresh's `event="vta.refresh"` line.
    pub(crate) fn log_label(self) -> &'static str {
        match self {
            #[cfg(feature = "didcomm")]
            Self::DidComm => "didcomm",
            #[cfg(feature = "tsp")]
            Self::Tsp => "tsp",
        }
    }
}

/// Why a loopback refresh did not produce a bundle.
#[derive(Debug)]
pub(crate) enum LoopbackError {
    /// Loopback does not apply here (the credential is not a `did:key`, the
    /// VTA holds no account): the refresh takes its ordinary path. The text
    /// names the reason and what fixes it.
    Unavailable(String),
    /// Loopback applied and failed: the refresh counts it as a failure.
    Failed(String),
    /// The DIDComm leg was not attempted: it would be classical where the VTA
    /// publishes a post-quantum key. [`Loopback::fetch_over`] turns it into a
    /// failure; it never reaches the refresh.
    #[cfg(feature = "didcomm")]
    WouldDowngrade(String),
}

impl std::fmt::Display for LoopbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(e) => write!(f, "VTA loopback unavailable: {e}"),
            Self::Failed(e) => write!(f, "VTA loopback failed: {e}"),
            #[cfg(feature = "didcomm")]
            Self::WouldDowngrade(e) => write!(f, "VTA loopback refused to downgrade: {e}"),
        }
    }
}

fn failed(e: impl std::fmt::Display) -> LoopbackError {
    LoopbackError::Failed(e.to_string())
}

/// The transports the loopback may use for the VTA, in the order to try them:
/// empty when the VTA routes neither DIDComm nor TSP through `mediator_did`.
///
/// Only a service that names this mediator counts: a VTA reached through
/// another mediator is dialled as before. With both, `prefers_tsp`
/// (`[secrets] vta_loopback_transport`, TSP by default) says which goes first;
/// the other is the fallback when the first gets no usable answer.
pub(crate) fn choose_transports(
    vta_document: &Document,
    mediator_did: &str,
    #[cfg_attr(not(feature = "tsp"), allow(unused_variables))] prefers_tsp: bool,
) -> Vec<LoopbackTransport> {
    let routes = VtaRoutes::from_document(vta_document, mediator_did);
    #[allow(unused_mut)]
    let mut order = Vec::with_capacity(2);
    #[cfg(feature = "didcomm")]
    if routes.didcomm_through_us() {
        order.push(LoopbackTransport::DidComm);
    }
    #[cfg(feature = "tsp")]
    if routes.tsp_through_us() {
        if prefers_tsp {
            order.insert(0, LoopbackTransport::Tsp);
        } else {
            order.push(LoopbackTransport::Tsp);
        }
    }
    order
}

/// The queues a loopback refresh uses: the VTA's, to deliver into, and the
/// credential DID's, to read the reply from. Implemented over the mediator's
/// store ([`StoreMailbox`]); a trait so the exchange can be tested without a
/// running mediator.
#[async_trait]
pub(crate) trait Mailbox: Send + Sync {
    /// Whether `did` holds an account here.
    async fn has_account(&self, did: &str) -> Result<bool, String>;
    /// Make sure the credential's DID, `client_did`, holds an account the VTA
    /// (`vta_did`) can deliver its reply to
    /// ([`ensure_vta_reply_account`](crate::common::vta_reply_account::ensure_vta_reply_account)).
    async fn ensure_reply_account(
        &self,
        client_did: &str,
        vta_did: &str,
    ) -> Result<ReplyAccount, String>;
    /// Store `data` in `to_did`'s queue, sent by `from_did`, notifying a live
    /// connection of `to_did`.
    async fn deliver(&self, to_did: &str, from_did: &str, data: &str) -> Result<(), String>;
    /// The messages in `did`'s inbox that arrived at or after `since_ms`, as
    /// `(message id, body)`, oldest first.
    async fn arrivals(&self, did: &str, since_ms: u64) -> Result<Vec<(String, String)>, String>;
    /// Delete `did`'s own copy of `msg_id`.
    async fn remove(&self, did: &str, msg_id: &str) -> Result<(), String>;
    /// The stored TSP relationship from `ours` to `theirs`.
    #[cfg(feature = "tsp")]
    async fn relationship(
        &self,
        ours: &str,
        theirs: &str,
    ) -> Result<Option<TspRelationshipRecord>, String>;
    /// Store the TSP relationship from `ours` to `theirs`.
    #[cfg(feature = "tsp")]
    async fn keep_relationship(
        &self,
        ours: &str,
        theirs: &str,
        record: &TspRelationshipRecord,
    ) -> Result<(), String>;
    /// Forget the TSP relationship from `ours` to `theirs`.
    #[cfg(feature = "tsp")]
    async fn forget_relationship(&self, ours: &str, theirs: &str) -> Result<(), String>;
}

/// [`Mailbox`] over the mediator's store.
pub(crate) struct StoreMailbox<'a> {
    pub state: &'a SharedData,
}

#[async_trait]
impl Mailbox for StoreMailbox<'_> {
    async fn has_account(&self, did: &str) -> Result<bool, String> {
        self.state
            .database
            .account_exists(&did_hash(did))
            .await
            .map_err(|e| e.to_string())
    }

    async fn ensure_reply_account(
        &self,
        client_did: &str,
        vta_did: &str,
    ) -> Result<ReplyAccount, String> {
        let outcome = ensure_vta_reply_account(
            self.state.database.as_ref(),
            client_did,
            vta_did,
            self.state.limits().access_list_limit,
        )
        .await
        .map_err(|e| e.to_string())?;
        match outcome {
            ReplyAccount::Created => info!(
                credential = %crate::log_events::did_log(client_did),
                vta = %crate::log_events::did_log(vta_did),
                "VTA loopback: created an account for the mediator's VTA credential to receive \
                 the VTA's replies; only the VTA may deliver to it"
            ),
            // Reported by the loopback as unavailable, with the fix.
            ReplyAccount::ExistingWithoutVta => {}
            ReplyAccount::Existing => {}
        }
        Ok(outcome)
    }

    async fn deliver(&self, to_did: &str, from_did: &str, data: &str) -> Result<(), String> {
        let expiry = self.state.clock.unix_secs() + self.state.limits().message_expiry_seconds;
        crate::messages::store::store_loopback_message(
            self.state,
            data,
            &did_hash(to_did),
            &did_hash(from_did),
            expiry,
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    async fn arrivals(&self, did: &str, since_ms: u64) -> Result<Vec<(String, String)>, String> {
        store_arrivals(self.state.database.as_ref(), did, since_ms).await
    }

    async fn remove(&self, did: &str, msg_id: &str) -> Result<(), String> {
        store_remove(self.state.database.as_ref(), did, msg_id).await
    }

    #[cfg(feature = "tsp")]
    async fn relationship(
        &self,
        ours: &str,
        theirs: &str,
    ) -> Result<Option<TspRelationshipRecord>, String> {
        self.state
            .database
            .tsp_relationship_get(ours, theirs)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "tsp")]
    async fn keep_relationship(
        &self,
        ours: &str,
        theirs: &str,
        record: &TspRelationshipRecord,
    ) -> Result<(), String> {
        self.state
            .database
            .tsp_relationship_put(ours, theirs, record)
            .await
            .map_err(|e| e.to_string())
    }

    #[cfg(feature = "tsp")]
    async fn forget_relationship(&self, ours: &str, theirs: &str) -> Result<(), String> {
        self.state
            .database
            .tsp_relationship_remove(ours, theirs)
            .await
            .map_err(|e| e.to_string())
    }
}

async fn store_arrivals(
    store: &dyn MediatorStore,
    did: &str,
    since_ms: u64,
) -> Result<Vec<(String, String)>, String> {
    let hash = did_hash(did);
    let start = format!("{since_ms}-0");
    let listed = store
        .list_messages(&hash, Folder::Inbox, Some((&start, "+")), SCAN_LIMIT)
        .await
        .map_err(|e| e.to_string())?;
    let ids: Vec<String> = listed.into_iter().map(|m| m.msg_id).collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let bodies = store
        .get_messages(&hash, &ids)
        .await
        .map_err(|e| e.to_string())?;
    Ok(ids
        .into_iter()
        .zip(bodies)
        .filter_map(|(id, m)| m.and_then(|m| m.msg).map(|body| (id, body)))
        .collect())
}

async fn store_remove(store: &dyn MediatorStore, did: &str, msg_id: &str) -> Result<(), String> {
    let hash = did_hash(did);
    store
        .delete_message_in(
            msg_id,
            MessageScope::Recipient(&hash),
            DeletionAuthority::Owner {
                did_hash: hash.clone(),
            },
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// One loopback `vta/contexts/secrets` exchange.
pub(crate) struct Loopback<'a, M: Mailbox> {
    pub mailbox: &'a M,
    pub did_resolver: &'a DIDCacheClient,
    /// The VTA's routing mediator — this one. Named in a TSP invite's reply
    /// path.
    #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
    pub mediator_did: &'a str,
    pub timeout: Duration,
}

impl<M: Mailbox> Loopback<'_, M> {
    /// Fetch the secrets bundle of `context_id` from the VTA over
    /// `transport`.
    pub(crate) async fn fetch_context_secrets(
        &self,
        credential: &CredentialBundle,
        context_id: &str,
        transport: LoopbackTransport,
    ) -> Result<DidSecretsBundle, LoopbackError> {
        let client_did = credential.did.as_str();
        let vta_did = credential.vta_did.as_str();
        if !client_did.starts_with("did:key:") {
            // The credential's key-agreement key is derived from its signing
            // seed only for a did:key; any other DID's keys live elsewhere.
            return Err(LoopbackError::Unavailable(format!(
                "the VTA credential (did {}) is not a did:key; re-provision the mediator \
                 with a did:key VTA credential",
                crate::log_events::did_log(client_did)
            )));
        }
        // The VTA's own account is the VTA's business: without one it is not
        // served here, and nothing is created for it.
        match self.mailbox.has_account(vta_did).await {
            Ok(true) => {}
            Ok(false) => {
                return Err(LoopbackError::Unavailable(format!(
                    "the VTA (did {}) holds no account on this mediator; the VTA must \
                     connect to this mediator (its account is created when it authenticates)",
                    crate::log_events::did_log(vta_did)
                )));
            }
            Err(e) => return Err(failed(format!("account lookup: {e}"))),
        }
        // The credential is the mediator's own, so its reply account is made
        // here when missing: a credential that never connected (a new one,
        // after a re-provision) has none.
        let reply_account = self
            .mailbox
            .ensure_reply_account(client_did, vta_did)
            .await
            .map_err(|e| failed(format!("the VTA credential's reply account: {e}")))?;
        if reply_account == ReplyAccount::ExistingWithoutVta {
            // Never adopted: nothing records that the mediator made it.
            return Err(LoopbackError::Unavailable(format!(
                "the mediator's VTA credential (did {}) already has an account here whose \
                 access list does not admit the VTA (did {}), so the VTA's reply could not \
                 reach it; the mediator does not change an account it did not just create: an \
                 admin must add the VTA's DID to that account's access list",
                crate::log_events::did_log(client_did),
                crate::log_events::did_log(vta_did)
            )));
        }

        let secrets = credential_secrets(credential).await?;
        let outcome = self
            .exchange_context_secrets(credential, context_id, transport, &secrets)
            .await;
        // Stop the resolver's task before the resolver goes: dropped
        // without it, the task finds its channel closed and warns
        // ("Secrets Task channel closed unexpectedly") after every refresh.
        secrets.stop().await;
        outcome
    }

    /// The request and reply of [`Self::fetch_context_secrets`], signed and
    /// opened with the credential's `secrets`.
    async fn exchange_context_secrets(
        &self,
        credential: &CredentialBundle,
        context_id: &str,
        transport: LoopbackTransport,
        #[cfg_attr(
            not(any(feature = "didcomm", feature = "tsp")),
            allow(unused_variables)
        )]
        secrets: &ThreadedSecretsResolver,
    ) -> Result<DidSecretsBundle, LoopbackError> {
        let client_did = credential.did.as_str();
        let vta_did = credential.vta_did.as_str();
        let tasks = DetachedTrustTasks::new(ClientIdentity::did_key(
            client_did,
            credential.private_key_multibase.clone(),
            vta_did,
        ));
        let request = tasks
            .context_secrets_request(context_id)
            .await
            .map_err(failed)?;

        let reply = match transport {
            #[cfg(feature = "didcomm")]
            LoopbackTransport::DidComm => {
                self.didcomm_exchange(client_did, vta_did, secrets, &request)
                    .await?
            }
            #[cfg(feature = "tsp")]
            LoopbackTransport::Tsp => {
                self.tsp_exchange(client_did, vta_did, secrets, &request)
                    .await?
            }
        };
        let bundle = tasks
            .open_context_secrets_reply(&request, reply)
            .await
            .map_err(failed)?;
        if bundle.secrets.is_empty() {
            return Err(failed("the VTA returned an empty secrets bundle"));
        }
        Ok(bundle)
    }

    /// Refuse the DIDComm leg when it would be classical and the VTA publishes
    /// a post-quantum key — for DIDComm (an ML-KEM key with the `pq-hybrid`
    /// profile) or for TSP (a hybrid encryption key). Authcrypt is hybrid only
    /// when both documents opt in, and the credential is a `did:key`, which
    /// never does; so against a post-quantum VTA this leg would be a downgrade
    /// from what the TSP leg seals to. Nothing has been sent when this refuses.
    #[cfg(feature = "didcomm")]
    async fn refuse_classical_didcomm(
        &self,
        client_did: &str,
        vta_did: &str,
    ) -> Result<(), LoopbackError> {
        let plan =
            crate::didcomm_compat::authcrypt_hybrid_plan(vta_did, client_did, self.did_resolver)
                .await
                .map_err(|e| failed(format!("the DIDComm keys: {e}")))?;
        if plan.hybrid {
            return Ok(());
        }
        if plan.recipient_opts_in || self.vta_tsp_key_is_post_quantum(vta_did).await {
            return Err(LoopbackError::WouldDowngrade(
                "the VTA publishes a post-quantum key; the DIDComm loopback would be classical"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Whether the key the VTA publishes for TSP is post-quantum (hybrid).
    #[cfg(feature = "didcomm")]
    async fn vta_tsp_key_is_post_quantum(
        &self,
        #[cfg_attr(not(feature = "tsp"), allow(unused_variables))] vta_did: &str,
    ) -> bool {
        #[cfg(feature = "tsp")]
        {
            affinidi_tsp::DidVidResolver::new(self.did_resolver.clone())
                .vid_keys(vta_did)
                .await
                .ok()
                .and_then(|k| k.encryption_key)
                .is_some_and(|k| k.is_post_quantum())
        }
        #[cfg(not(feature = "tsp"))]
        false
    }

    /// Fetch over `transports` in order: the first is the preferred one, the
    /// next is tried when it fails. A DIDComm leg that would downgrade from the
    /// VTA's post-quantum key is never tried: first in line (DIDComm named in
    /// `[secrets] vta_loopback_transport`, or the only transport routed here)
    /// that fails the refresh with the reason; as a fallback it ends the
    /// attempt with the earlier failure. Gives the bundle and the transport
    /// that fetched it.
    pub(crate) async fn fetch_over(
        &self,
        credential: &CredentialBundle,
        context_id: &str,
        transports: &[LoopbackTransport],
    ) -> Result<(DidSecretsBundle, LoopbackTransport), LoopbackError> {
        let mut last: Option<LoopbackError> = None;
        for (i, transport) in transports.iter().enumerate() {
            match self
                .fetch_context_secrets(credential, context_id, *transport)
                .await
            {
                Ok(bundle) => return Ok((bundle, *transport)),
                Err(e @ LoopbackError::Unavailable(_)) => return Err(e),
                #[cfg(feature = "didcomm")]
                Err(LoopbackError::WouldDowngrade(why)) => {
                    return Err(match last {
                        None if routes_tsp(transports) => failed(format!(
                            "{why}; use tsp ([secrets] vta_loopback_transport = \"tsp\")"
                        )),
                        None => failed(format!(
                            "{why}, and the VTA routes no TSP through this mediator; \
                             not refreshing over a downgraded channel"
                        )),
                        Some(LoopbackError::Failed(earlier)) => {
                            failed(format!("{earlier}; not retried over DIDComm: {why}"))
                        }
                        Some(other) => other,
                    });
                }
                Err(e @ LoopbackError::Failed(_)) => {
                    if let Some(next) = transports.get(i + 1) {
                        warn!(
                            error = %e,
                            "VTA loopback over {transport:?} got no usable answer; trying {next:?}"
                        );
                    }
                    last = Some(e);
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            LoopbackError::Unavailable("the VTA routes no transport through this mediator".into())
        }))
    }

    /// The reply is looked for among messages that arrive after the request
    /// goes out: what is already in the queue is noted now and never read, let
    /// alone taken. The window starts a little early because a store's message
    /// ids carry its own clock, which may not be ours.
    #[cfg(feature = "didcomm")]
    async fn window_from_now(&self, client_did: &str) -> Result<ReplyWindow, LoopbackError> {
        let since_ms = now_ms().saturating_sub(CLOCK_MARGIN.as_millis() as u64);
        let already_queued: HashSet<String> = self
            .mailbox
            .arrivals(client_did, since_ms)
            .await
            .map_err(|e| failed(format!("read the reply queue: {e}")))?
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        Ok(ReplyWindow {
            since_ms,
            already_queued,
        })
    }

    #[cfg(feature = "didcomm")]
    async fn didcomm_exchange(
        &self,
        client_did: &str,
        vta_did: &str,
        secrets: &ThreadedSecretsResolver,
        request: &DetachedRequest,
    ) -> Result<serde_json::Value, LoopbackError> {
        self.refuse_classical_didcomm(client_did, vta_did).await?;
        let window = self.window_from_now(client_did).await?;
        let now = now_ms() / 1000;
        let msg_id = uuid::Uuid::new_v4().to_string();
        let message = affinidi_messaging_didcomm::message::Message::build(
            msg_id.clone(),
            TRUST_TASK_ENVELOPE_TYPE.to_string(),
            request.document().clone(),
        )
        .from(client_did.to_string())
        .to(vta_did.to_string())
        .created_time(now)
        .expires_time(now + self.timeout.as_secs().max(1))
        .finalize();
        let (packed, _) = crate::didcomm_compat::pack_encrypted(
            &message,
            vta_did,
            Some(client_did),
            self.did_resolver,
            secrets,
        )
        .await
        .map_err(|e| failed(format!("authcrypt to the VTA: {e}")))?;
        self.mailbox
            .deliver(vta_did, client_did, &packed)
            .await
            .map_err(|e| failed(format!("deliver to the VTA's queue: {e}")))?;
        debug!(%vta_did, "VTA loopback: DIDComm request queued for the VTA");

        let msg_id = &msg_id;
        self.await_reply(client_did, window, |body, fresh| async move {
            if !fresh {
                return Pick::NotOurs;
            }
            // A message whose envelope names another sender is not opened, so
            // that sender's DID is not looked up.
            let Ok(envelope) =
                crate::didcomm_compat::MetaEnvelope::new(&body, self.did_resolver).await
            else {
                return Pick::NotOurs;
            };
            if envelope
                .from_did
                .as_deref()
                .is_some_and(|did| did != vta_did)
            {
                return Pick::NotOurs;
            }
            // The VTA is trusted: a key of its own that the cached document
            // lacks is re-resolved. No other sender's DID is.
            let Ok((msg, meta)) = crate::did_refresh::with_refresh(
                vta_did,
                envelope.unpack(self.did_resolver, secrets),
            )
            .await
            else {
                return Pick::NotOurs;
            };
            // Only an authenticated, encrypted answer from the VTA to this very
            // message: anything else in the queue is somebody else's.
            let from_vta = msg.from.as_deref().map(bare_did) == Some(vta_did);
            if msg.thid.as_deref() != Some(msg_id.as_str())
                || !from_vta
                || !meta.encrypted
                || !meta.authenticated
            {
                return Pick::NotOurs;
            }
            if msg.typ.ends_with("/problem-report") {
                // A DIDComm-level refusal (the VTA could not run the task at
                // all); a Trust Task error comes as an envelope and is read
                // by `open_context_secrets_reply`.
                let comment = msg
                    .body
                    .get("comment")
                    .and_then(|c| c.as_str())
                    .unwrap_or("problem report")
                    .to_string();
                return Pick::Refused(comment);
            }
            if msg.typ != TRUST_TASK_ENVELOPE_TYPE {
                return Pick::NotOurs;
            }
            Pick::Reply(msg.body)
        })
        .await
    }

    #[cfg(feature = "tsp")]
    async fn tsp_exchange(
        &self,
        client_did: &str,
        vta_did: &str,
        secrets: &ThreadedSecretsResolver,
        request: &DetachedRequest,
    ) -> Result<serde_json::Value, LoopbackError> {
        use affinidi_tsp::message::control::{ControlMessage, ControlType};
        use affinidi_tsp::{DidVidResolver, MessageType};
        use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};

        let identity = crate::tsp_identity::MediatorTspIdentity::derive(
            client_did,
            self.did_resolver,
            secrets,
        )
        .await
        .map_err(|e| failed(format!("the credential's TSP keys: {e}")))?;
        let vta = DidVidResolver::new(self.did_resolver.clone())
            .vid_keys(vta_did)
            .await
            .map_err(|e| failed(format!("the VTA's TSP keys: {e}")))?;
        // `seal_to` takes the key the VTA publishes for TSP — the
        // MLKEM768-X25519 hybrid when it has one — never a weaker one.
        let seal = |payload: &[u8], kind: MessageType| {
            identity
                .seal_to(&vta, payload, kind, false)
                .map_err(|e| failed(format!("seal to the VTA: {e}")))
        };

        let digest = match self
            .mailbox
            .relationship(client_did, vta_did)
            .await
            .map_err(|e| failed(format!("read the TSP relationship: {e}")))?
        {
            Some(record) => record.invite_digest,
            None => {
                // §7.2.2: the VTA admits application messages only inside a
                // relationship. An invite is enough for that; its reply path
                // is this mediator, then the credential, as the messaging SDK
                // sends. Recorded durably, so a restart does not invite again.
                let invite = ControlMessage::invite_routed(vec![
                    self.mediator_did.to_string(),
                    client_did.to_string(),
                ]);
                let packed = seal(&invite.encode(), MessageType::Control)?;
                self.mailbox
                    .deliver(
                        vta_did,
                        client_did,
                        &BASE64_URL_SAFE_NO_PAD.encode(&packed.bytes),
                    )
                    .await
                    .map_err(|e| failed(format!("deliver the TSP invite: {e}")))?;
                let record = TspRelationshipRecord {
                    invite_digest: hex_lower(&packed.thread_digest),
                    invited_at: now_ms() / 1000,
                };
                self.mailbox
                    .keep_relationship(client_did, vta_did, &record)
                    .await
                    .map_err(|e| failed(format!("record the TSP relationship: {e}")))?;
                debug!(%vta_did, "VTA loopback: TSP relationship invite queued for the VTA");
                record.invite_digest
            }
        };

        // What is queued before the request goes out cannot answer it.
        let already_queued: HashSet<String> = self
            .mailbox
            .arrivals(client_did, 0)
            .await
            .map_err(|e| failed(format!("read the reply queue: {e}")))?
            .into_iter()
            .map(|(id, _)| id)
            .collect();

        // The TSP binding (https://trusttasks.org/binding/tsp/0.1): the
        // document rides in its envelope, which the VTA requires.
        let payload = vta_sdk::tsp_binding::wrap_envelope(&request.to_bytes().map_err(failed)?);
        let packed = seal(&payload, MessageType::Direct)?;
        self.mailbox
            .deliver(
                vta_did,
                client_did,
                &BASE64_URL_SAFE_NO_PAD.encode(&packed.bytes),
            )
            .await
            .map_err(|e| failed(format!("deliver to the VTA's queue: {e}")))?;
        debug!(%vta_did, "VTA loopback: TSP request queued for the VTA");

        // The whole queue, not only what arrives from now on: the VTA's accept
        // of an invite sent on an earlier tick may be waiting there. Each
        // message is still only opened, never touched, unless it is from the
        // VTA to the credential and answers this relationship or (arriving
        // after the request) this request.
        let window = ReplyWindow {
            since_ms: 0,
            already_queued,
        };
        let request_id = request.id();
        let identity = &identity;
        let digest = digest.as_str();
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let cancelled = &cancelled;
        let outcome = self
            .await_reply(client_did, window, |body, fresh| async move {
                let Ok(raw) = BASE64_URL_SAFE_NO_PAD.decode(body.trim()) else {
                    return Pick::NotOurs;
                };
                if !affinidi_tsp::is_tsp(&raw) {
                    return Pick::NotOurs;
                }
                // Opening verifies the VTA's signature over the message.
                let Ok((opened, _)) = identity.open(self.did_resolver, &raw, vta_did).await else {
                    return Pick::NotOurs;
                };
                if opened.sender != vta_did || opened.receiver != client_did {
                    return Pick::NotOurs;
                }
                match opened.message_type {
                    MessageType::Control => {
                        // An accept or a cancel naming this relationship's
                        // invite: answered, so it is removed from the queue.
                        let Some(control) = opened.control else {
                            return Pick::NotOurs;
                        };
                        let names_ours = control.reply.is_some_and(|r| hex_lower(&r) == digest);
                        match control.control_type {
                            ControlType::RelationshipFormingAccept if names_ours => Pick::Ours,
                            ControlType::RelationshipCancel if names_ours => {
                                cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
                                Pick::Ours
                            }
                            _ => Pick::NotOurs,
                        }
                    }
                    MessageType::Direct if fresh => {
                        let Ok(document) = vta_sdk::tsp_binding::open_envelope(&opened.payload)
                        else {
                            return Pick::NotOurs;
                        };
                        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&document) else {
                            return Pick::NotOurs;
                        };
                        match doc.get("threadId").and_then(|t| t.as_str()) {
                            Some(thread) if thread == request_id => Pick::Reply(doc),
                            // The VTA's refusal of a frame it could not read
                            // as a request carries no thread (it never saw
                            // the request's id). Only the VTA, sealed to the
                            // credential, after this request went out, sends
                            // one: that is this exchange's answer.
                            None if is_trust_task_error(&doc) => {
                                Pick::Refused(trust_task_error_reason(&doc))
                            }
                            _ => Pick::NotOurs,
                        }
                    }
                    _ => Pick::NotOurs,
                }
            })
            .await;
        if outcome.is_err() || cancelled.load(std::sync::atomic::Ordering::Relaxed) {
            // No answer, or the VTA ended the relationship: it may no longer
            // hold it, so the next refresh forms it again.
            if let Err(e) = self.mailbox.forget_relationship(client_did, vta_did).await {
                debug!("VTA loopback: could not forget the TSP relationship: {e}");
            }
        }
        outcome
    }

    /// Read `client_did`'s queue until `answers` picks a message as the
    /// reply (or as the VTA's refusal), then delete that one message and
    /// return the reply. `answers` is told whether the message arrived after
    /// the request went out (it was not in the window's `already_queued`). A message
    /// `answers` marks [`Pick::Ours`] (a relationship control answer) is
    /// deleted too; one it marks [`Pick::NotOurs`] is never touched. No
    /// message is read twice.
    async fn await_reply<F, Fut>(
        &self,
        client_did: &str,
        window: ReplyWindow,
        answers: F,
    ) -> Result<serde_json::Value, LoopbackError>
    where
        F: Fn(String, bool) -> Fut,
        Fut: std::future::Future<Output = Pick>,
    {
        let deadline = tokio::time::Instant::now() + self.timeout;
        let too_late = || {
            failed(format!(
                "no reply from the VTA within {}s",
                self.timeout.as_secs()
            ))
        };
        let ReplyWindow {
            since_ms,
            already_queued,
        } = window;
        let mut seen: HashSet<String> = HashSet::new();
        loop {
            let arrivals = self
                .mailbox
                .arrivals(client_did, since_ms)
                .await
                .map_err(|e| failed(format!("read the reply queue: {e}")))?;
            for (id, body) in arrivals {
                if !seen.insert(id.clone()) {
                    continue;
                }
                let fresh = !already_queued.contains(&id);
                let pick = tokio::time::timeout_at(deadline, answers(body, fresh))
                    .await
                    .map_err(|_| too_late())?;
                match pick {
                    Pick::Reply(reply) => {
                        self.mailbox
                            .remove(client_did, &id)
                            .await
                            .map_err(|e| failed(format!("delete the reply: {e}")))?;
                        return Ok(reply);
                    }
                    Pick::Refused(reason) => {
                        if let Err(e) = self.mailbox.remove(client_did, &id).await {
                            debug!("VTA loopback: could not delete the VTA's refusal: {e}");
                        }
                        return Err(failed(format!("the VTA refused the request: {reason}")));
                    }
                    #[cfg(feature = "tsp")]
                    Pick::Ours => {
                        if let Err(e) = self.mailbox.remove(client_did, &id).await {
                            debug!("VTA loopback: could not delete a relationship answer: {e}");
                        }
                    }
                    Pick::NotOurs => {}
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(too_late());
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }
}

/// Where the reply is looked for: messages from `since_ms` on. Those already
/// queued when the request went out cannot answer it.
/// What [`Loopback::await_reply`] makes of one message in the queue.
enum Pick {
    /// The reply to this request: take it.
    Reply(serde_json::Value),
    /// The VTA's refusal of this request, with its reason: take it and fail
    /// now rather than wait out the timeout.
    Refused(String),
    /// The VTA's answer to this relationship (an accept, a cancel): delete it.
    #[cfg(feature = "tsp")]
    Ours,
    /// Somebody else's: leave it.
    NotOurs,
}

struct ReplyWindow {
    since_ms: u64,
    already_queued: HashSet<String>,
}

/// The credential's signing and key-agreement secrets, in a resolver of their
/// own: the credential is not one of the mediator's operating identities. No
/// error names or carries the key material.
async fn credential_secrets(
    credential: &CredentialBundle,
) -> Result<ThreadedSecretsResolver, LoopbackError> {
    let seed = vta_sdk::did_key::decode_private_key_multibase(&credential.private_key_multibase)
        .map_err(|_| {
            LoopbackError::Unavailable("the VTA credential's key does not decode".into())
        })?;
    let keys = vta_sdk::did_key::secrets_from_did_key(&credential.did, &seed).map_err(|_| {
        LoopbackError::Unavailable("the VTA credential's keys cannot be derived".into())
    })?;
    let (resolver, _handle) = ThreadedSecretsResolver::new(None).await;
    resolver
        .insert_vec(&[keys.signing, keys.key_agreement])
        .await;
    Ok(resolver)
}

#[cfg(feature = "didcomm")]
fn bare_did(kid: &str) -> &str {
    kid.split('#').next().unwrap_or(kid)
}

#[cfg(feature = "didcomm")]
fn routes_tsp(
    #[cfg_attr(not(feature = "tsp"), allow(unused_variables))] transports: &[LoopbackTransport],
) -> bool {
    #[cfg(feature = "tsp")]
    return transports.contains(&LoopbackTransport::Tsp);
    #[cfg(not(feature = "tsp"))]
    false
}

/// Whether `doc` is a Trust Task error document.
#[cfg(feature = "tsp")]
fn is_trust_task_error(doc: &serde_json::Value) -> bool {
    doc.get("type")
        .and_then(|t| t.as_str())
        .is_some_and(|t| t.starts_with("https://trusttasks.org/spec/trust-task-error/"))
}

/// A Trust Task error's reason, for the log: its code and message, nothing
/// else from the document.
#[cfg(feature = "tsp")]
fn trust_task_error_reason(doc: &serde_json::Value) -> String {
    let payload = doc.get("payload");
    let field = |name: &str| {
        payload
            .and_then(|p| p.get(name))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .chars()
            .take(300)
            .collect::<String>()
    };
    match (field("code"), field("message")) {
        (c, m) if c.is_empty() && m.is_empty() => "a Trust Task error".into(),
        (c, m) => format!("{c}: {m}"),
    }
}

#[cfg(feature = "tsp")]
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(all(test, feature = "memory-backend"))]
mod tests {
    //! The exchange against the mediator's own memory store and a mock VTA:
    //! the mock reads its queue, opens the request with its own keys, answers
    //! as the VTA does (a signed Trust Task response, packed back to the
    //! requester), and stores the answer in the requester's queue.

    use super::*;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use serde_json::{Value, json};
    use std::sync::Arc;

    const MEDIATOR_DID: &str = "did:example:this-mediator";

    struct Party {
        did: String,
        seed: String,
    }

    fn party() -> Party {
        let (did, seed, _) = vta_sdk::did_key::generate_did_key().unwrap();
        Party { did, seed }
    }

    struct MemMailbox {
        store: Arc<dyn MediatorStore>,
        accounts: HashSet<String>,
    }

    #[async_trait]
    impl Mailbox for MemMailbox {
        async fn has_account(&self, did: &str) -> Result<bool, String> {
            Ok(self.accounts.contains(did))
        }
        async fn ensure_reply_account(
            &self,
            client_did: &str,
            vta_did: &str,
        ) -> Result<ReplyAccount, String> {
            ensure_vta_reply_account(self.store.as_ref(), client_did, vta_did, 100)
                .await
                .map_err(|e| e.to_string())
        }
        async fn deliver(&self, to_did: &str, from_did: &str, data: &str) -> Result<(), String> {
            self.store
                .store_message(
                    "test",
                    data,
                    &did_hash(to_did),
                    Some(&did_hash(from_did)),
                    now_ms() / 1000 + 600,
                    10_000,
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
        async fn arrivals(
            &self,
            did: &str,
            since_ms: u64,
        ) -> Result<Vec<(String, String)>, String> {
            store_arrivals(self.store.as_ref(), did, since_ms).await
        }
        async fn remove(&self, did: &str, msg_id: &str) -> Result<(), String> {
            store_remove(self.store.as_ref(), did, msg_id).await
        }
        #[cfg(feature = "tsp")]
        async fn relationship(
            &self,
            ours: &str,
            theirs: &str,
        ) -> Result<Option<TspRelationshipRecord>, String> {
            self.store
                .tsp_relationship_get(ours, theirs)
                .await
                .map_err(|e| e.to_string())
        }
        #[cfg(feature = "tsp")]
        async fn keep_relationship(
            &self,
            ours: &str,
            theirs: &str,
            record: &TspRelationshipRecord,
        ) -> Result<(), String> {
            self.store
                .tsp_relationship_put(ours, theirs, record)
                .await
                .map_err(|e| e.to_string())
        }
        #[cfg(feature = "tsp")]
        async fn forget_relationship(&self, ours: &str, theirs: &str) -> Result<(), String> {
            self.store
                .tsp_relationship_remove(ours, theirs)
                .await
                .map_err(|e| e.to_string())
        }
    }

    async fn resolver() -> DIDCacheClient {
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap()
    }

    fn credential(client: &Party, vta: &Party) -> CredentialBundle {
        CredentialBundle {
            did: client.did.clone(),
            private_key_multibase: client.seed.clone(),
            vta_did: vta.did.clone(),
            vta_url: None,
        }
    }

    /// How the mock VTA answers.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Answer {
        /// As the VTA does.
        Faithfully,
        /// Signed and packed by someone other than the VTA.
        #[cfg(feature = "didcomm")]
        AsStranger,
        /// On another thread.
        OffThread,
        /// Sent by the VTA and signed by it, but its payload changed after it
        /// was signed.
        Tampered,
        /// Sent by the VTA, but the Trust Task inside is signed by another DID.
        SignedByAnother,
        /// Refuse the request as unreadable, as the VTA refuses a TSP frame
        /// that is not a binding envelope.
        #[cfg(feature = "tsp")]
        RefuseUnreadable,
        /// Answer DIDComm and never TSP.
        #[cfg(feature = "tsp")]
        DidCommOnly,
    }

    /// The VTA's signed response document to `request`.
    async fn respond(request: Value, signer: &Party, answer: Answer) -> Value {
        let req: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(request).unwrap();
        let payload = json!({
            "did": "did:example:operating",
            "secrets": [{
                "keyId": "did:example:operating#key-0",
                "keyType": "ed25519",
                // A fresh key each time: no key-shaped literal in the source.
                "privateKeyMultibase": vta_sdk::did_key::generate_did_key().unwrap().1,
            }],
        });
        let mut resp = req.respond_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
        resp.issuer = Some(signer.did.clone());
        resp.recipient = req.issuer.clone();
        if answer == Answer::OffThread {
            resp.thread_id = Some("urn:uuid:some-other-request".into());
        }
        let tampered = answer == Answer::Tampered;
        // Signed as JSON: the framework types here may be of another generation
        // than vta-sdk's.
        let seed = vta_sdk::did_key::decode_private_key_multibase(&signer.seed).unwrap();
        let keys = vta_sdk::did_key::secrets_from_did_key(&signer.did, &seed).unwrap();
        let mut doc = trust_tasks_proof::affinidi::sign_trust_task(
            &serde_json::to_value(&resp).unwrap(),
            &keys.signing,
            trust_tasks_proof::affinidi::SignOptions::new(),
        )
        .await
        .unwrap();
        if tampered {
            // Someone on the path swaps in a key of their own.
            doc["payload"]["secrets"][0]["privateKeyMultibase"] =
                json!(vta_sdk::did_key::generate_did_key().unwrap().1);
        }
        doc
    }

    async fn secrets_of(p: &Party) -> ThreadedSecretsResolver {
        credential_secrets(&CredentialBundle {
            did: p.did.clone(),
            private_key_multibase: p.seed.clone(),
            vta_did: String::new(),
            vta_url: None,
        })
        .await
        .unwrap()
    }

    /// Stops a mock party's resolver when the (aborted) mock drops it, so its
    /// task does not warn of a closed channel: a test can then tell the
    /// loopback's own resolver from the mock's.
    struct StopOnDrop(ThreadedSecretsResolver);

    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            let resolver = self.0.clone();
            tokio::spawn(async move { resolver.stop().await });
        }
    }

    /// Answer every request in the VTA's queue once, as `answer` says.
    async fn mock_vta(
        mailbox: Arc<MemMailbox>,
        vta: Party,
        stranger: Party,
        client_did: String,
        answer: Answer,
    ) {
        let resolver = resolver().await;
        let (signer, sender) = match answer {
            #[cfg(feature = "didcomm")]
            Answer::AsStranger => (&stranger, &stranger),
            Answer::SignedByAnother => (&stranger, &vta),
            _ => (&vta, &vta),
        };
        let signer_secrets = secrets_of(sender).await;
        let vta_secrets = secrets_of(&vta).await;
        let _stop = (
            StopOnDrop(signer_secrets.clone()),
            StopOnDrop(vta_secrets.clone()),
        );
        let mut done: HashSet<String> = HashSet::new();
        loop {
            for (id, body) in mailbox.arrivals(&vta.did, 0).await.unwrap() {
                if !done.insert(id) {
                    continue;
                }
                // DIDComm.
                #[cfg(feature = "didcomm")]
                if let Ok((msg, meta)) =
                    crate::didcomm_compat::unpack(&body, &resolver, &vta_secrets).await
                {
                    // As the VTA's DIDComm inbound: routed only at the binding
                    // envelope type, the authcrypt sender is the caller.
                    if msg.typ != TRUST_TASK_ENVELOPE_TYPE
                        || !meta.authenticated
                        || msg.from.as_deref() != Some(client_did.as_str())
                    {
                        continue;
                    }
                    let reply_doc = respond(msg.body.clone(), signer, answer).await;
                    let reply = affinidi_messaging_didcomm::message::Message::build(
                        uuid::Uuid::new_v4().to_string(),
                        TRUST_TASK_ENVELOPE_TYPE.to_string(),
                        reply_doc,
                    )
                    .from(sender.did.clone())
                    .to(client_did.clone())
                    .thid(msg.id.clone())
                    .finalize();
                    let (packed, _) = crate::didcomm_compat::pack_encrypted(
                        &reply,
                        &client_did,
                        Some(&sender.did),
                        &resolver,
                        &signer_secrets,
                    )
                    .await
                    .unwrap();
                    mailbox
                        .deliver(&client_did, &sender.did, &packed)
                        .await
                        .unwrap();
                    continue;
                }
                // TSP.
                #[cfg(feature = "tsp")]
                if answer != Answer::DidCommOnly {
                    use affinidi_tsp::MessageType;
                    use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
                    let raw = BASE64_URL_SAFE_NO_PAD.decode(body.trim()).unwrap();
                    let me = crate::tsp_identity::MediatorTspIdentity::derive(
                        &vta.did,
                        &resolver,
                        &vta_secrets,
                    )
                    .await
                    .unwrap();
                    let (opened, _) = me.open(&resolver, &raw, &client_did).await.unwrap();
                    if opened.message_type == MessageType::Control {
                        // Accept the invite, back to the requester's queue.
                        let accept = affinidi_tsp::message::control::ControlMessage::accept(
                            opened.thread_digest,
                        );
                        let packed = me
                            .seal(
                                &resolver,
                                &client_did,
                                &accept.encode(),
                                MessageType::Control,
                                false,
                            )
                            .await
                            .unwrap();
                        mailbox
                            .deliver(
                                &client_did,
                                &vta.did,
                                &BASE64_URL_SAFE_NO_PAD.encode(&packed.bytes),
                            )
                            .await
                            .unwrap();
                        continue;
                    }
                    // As the VTA's tsp_inbound: the payload must be the TSP
                    // binding envelope; anything else is refused with a
                    // threadless malformed-request error, itself enveloped.
                    let reply_doc = match vta_sdk::tsp_binding::open_envelope(&opened.payload) {
                        Ok(document) if answer != Answer::RefuseUnreadable => {
                            let request: Value = serde_json::from_slice(&document).unwrap();
                            respond(request, signer, answer).await
                        }
                        Ok(_) | Err(_) => json!({
                            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                            "type": "https://trusttasks.org/spec/trust-task-error/0.1",
                            "issuer": vta.did,
                            "payload": {
                                "code": "malformedRequest",
                                "message": "TSP payload is not a binding envelope",
                            },
                        }),
                    };
                    let from = crate::tsp_identity::MediatorTspIdentity::derive(
                        &sender.did,
                        &resolver,
                        &signer_secrets,
                    )
                    .await
                    .unwrap();
                    let packed = from
                        .seal(
                            &resolver,
                            &client_did,
                            &vta_sdk::tsp_binding::wrap_envelope(
                                &serde_json::to_vec(&reply_doc).unwrap(),
                            ),
                            MessageType::Direct,
                            false,
                        )
                        .await
                        .unwrap();
                    mailbox
                        .deliver(
                            &client_did,
                            &sender.did,
                            &BASE64_URL_SAFE_NO_PAD.encode(&packed.bytes),
                        )
                        .await
                        .unwrap();
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    struct Run {
        /// The last fetch's outcome, and the transport that fetched it.
        result: Result<(DidSecretsBundle, LoopbackTransport), LoopbackError>,
        /// The store the run used.
        #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
        store: Arc<dyn MediatorStore>,
        #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
        client: String,
        #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
        vta: String,
        /// What is left in the requester's queue.
        left: Vec<(String, String)>,
        /// What the VTA's queue received.
        vta_queue: Vec<(String, String)>,
    }

    async fn run(transport: LoopbackTransport, answer: Answer, timeout: Duration) -> Run {
        run_n(&[transport], answer, timeout, 1).await
    }

    /// `fetches` refreshes in a row against one store and one VTA, as a
    /// mediator does across ticks (and, the store being durable, restarts).
    async fn run_n(
        transports: &[LoopbackTransport],
        answer: Answer,
        timeout: Duration,
        fetches: usize,
    ) -> Run {
        let (client, vta, stranger) = (party(), party(), party());
        let store: Arc<dyn MediatorStore> = Arc::new(crate::store::MemoryStore::new());
        let mailbox = Arc::new(MemMailbox {
            store: store.clone(),
            accounts: [client.did.clone(), vta.did.clone()].into(),
        });
        // Somebody else's message, already waiting for the requester.
        mailbox
            .deliver(&client.did, &stranger.did, "an unrelated message")
            .await
            .unwrap();

        let mock = tokio::spawn(mock_vta(
            mailbox.clone(),
            Party {
                did: vta.did.clone(),
                seed: vta.seed.clone(),
            },
            stranger,
            client.did.clone(),
            answer,
        ));
        let resolver = resolver().await;
        let mut result = Err(LoopbackError::Unavailable("no fetch".into()));
        for _ in 0..fetches {
            result = Loopback {
                mailbox: mailbox.as_ref(),
                did_resolver: &resolver,
                mediator_did: MEDIATOR_DID,
                timeout,
            }
            .fetch_over(&credential(&client, &vta), "mediator", transports)
            .await;
        }
        mock.abort();
        Run {
            result,
            store,
            client: client.did.clone(),
            vta: vta.did.clone(),
            left: mailbox.arrivals(&client.did, 0).await.unwrap(),
            vta_queue: mailbox.arrivals(&vta.did, 0).await.unwrap(),
        }
    }

    fn assert_fetched(run: &Run, via: LoopbackTransport) {
        let (bundle, fetched_via) = run.result.as_ref().expect("the loopback fetch succeeds");
        assert_eq!(
            *fetched_via, via,
            "the transport that fetched it is reported"
        );
        assert_eq!(bundle.did, "did:example:operating");
        assert_eq!(bundle.secrets.len(), 1);
        // The reply was taken; the unrelated message was not.
        assert_eq!(run.left.len(), 1, "only the unrelated message is left");
        assert_eq!(run.left[0].1, "an unrelated message");
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn didcomm_request_reaches_the_vta_queue_and_its_reply_is_taken() {
        let run = run(
            LoopbackTransport::DidComm,
            Answer::Faithfully,
            Duration::from_secs(10),
        )
        .await;
        assert_fetched(&run, LoopbackTransport::DidComm);
        assert_eq!(run.vta_queue.len(), 1, "one authcrypt request");
        assert!(
            !run.vta_queue[0].1.contains("contexts/secrets"),
            "the request is end-to-end encrypted"
        );
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn tsp_invite_and_request_reach_the_vta_queue_and_its_reply_is_taken() {
        let run = run(
            LoopbackTransport::Tsp,
            Answer::Faithfully,
            Duration::from_secs(10),
        )
        .await;
        assert_fetched(&run, LoopbackTransport::Tsp);
        assert_eq!(
            run.vta_queue.len(),
            2,
            "a relationship invite, then the request"
        );
        // The VTA's accept was taken from the queue with the reply (the
        // unrelated message alone is left, see `assert_fetched`), and the
        // relationship is on record.
        let record = run
            .store
            .tsp_relationship_get(&run.client, &run.vta)
            .await
            .unwrap()
            .expect("the relationship is recorded");
        assert_eq!(record.invite_digest.len(), 64);
    }

    /// The credential's secrets resolver is stopped when the fetch is done,
    /// not dropped: dropped, its task warned "Secrets Task channel closed
    /// unexpectedly" after every refresh.
    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn the_credential_resolver_is_stopped_without_a_warning() {
        #[derive(Clone, Default)]
        struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let capture = Capture::default();
        let writer = capture.clone();
        // A current-thread runtime: the resolver's task logs on this thread.
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::WARN)
                .with_ansi(false)
                .with_writer(move || writer.clone())
                .finish(),
        );

        let run = run(
            LoopbackTransport::Tsp,
            Answer::Faithfully,
            Duration::from_secs(10),
        )
        .await;
        assert_fetched(&run, LoopbackTransport::Tsp);
        // Let the resolver's task see its channel go.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(
            !logs.contains("Secrets Task channel closed unexpectedly"),
            "{logs}"
        );
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn the_vtas_tsp_refusal_fails_the_refresh_at_once() {
        let started = std::time::Instant::now();
        let run = run(
            LoopbackTransport::Tsp,
            Answer::RefuseUnreadable,
            Duration::from_secs(20),
        )
        .await;
        match &run.result {
            Err(LoopbackError::Failed(reason)) => {
                assert!(reason.contains("malformedRequest"), "{reason}")
            }
            other => panic!("expected the VTA's refusal, got {:?}", other.as_ref().err()),
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the refusal ends the exchange without waiting for the timeout"
        );
        assert_eq!(
            run.left.len(),
            1,
            "the refusal was taken; the unrelated message was not"
        );
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_recorded_tsp_relationship_is_not_invited_again() {
        let run = run_n(
            &[LoopbackTransport::Tsp],
            Answer::Faithfully,
            Duration::from_secs(10),
            2,
        )
        .await;
        assert_fetched(&run, LoopbackTransport::Tsp);
        assert_eq!(
            run.vta_queue.len(),
            3,
            "one invite, then a request for each refresh"
        );
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_didcomm_answer_from_anyone_but_the_vta_is_left_alone() {
        let run = run(
            LoopbackTransport::DidComm,
            Answer::AsStranger,
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(run.result, Err(LoopbackError::Failed(_))));
        assert_eq!(run.left.len(), 2, "neither message was taken");
    }

    /// A message from somebody else that arrives before the VTA's reply is not
    /// opened: its sender's DID is not looked up, and the reply is still taken.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn another_senders_did_is_not_looked_up() {
        use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
        use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
        use std::sync::atomic::{AtomicUsize, Ordering};

        // The host of the sender's did:web: takes connections, never answers.
        let host = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let skid = format!(
            "did:web:127.0.0.1%3A{}#key-1",
            host.local_addr().unwrap().port()
        );
        let look_ups = Arc::new(AtomicUsize::new(0));
        let counted = look_ups.clone();
        let host = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = host.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                held.push(stream);
            }
        });

        let resolver = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_host_policy(HostPolicy::AllowPrivate)
                .build(),
        )
        .await
        .unwrap();
        let (client, vta) = (party(), party());
        let client_kid = resolver
            .resolve(&client.did)
            .await
            .unwrap()
            .doc
            .key_agreement[0]
            .get_id()
            .to_string();
        let header = json!({
            "typ": "application/didcomm-encrypted+json",
            "alg": "ECDH-1PU+A256KW",
            "enc": "A256CBC-HS512",
            "skid": skid,
            "apu": BASE64_URL_SAFE_NO_PAD.encode(&skid),
            "apv": "",
            "epk": {"kty": "OKP", "crv": "X25519", "x": BASE64_URL_SAFE_NO_PAD.encode([9u8; 32])},
        });
        let frame = json!({
            "protected": BASE64_URL_SAFE_NO_PAD.encode(header.to_string()),
            "recipients": [{"header": {"kid": client_kid}, "encrypted_key": "AA"}],
            "iv": "AA",
            "ciphertext": "AA",
            "tag": "AA",
        })
        .to_string();

        let mailbox = Arc::new(MemMailbox {
            store: Arc::new(crate::store::MemoryStore::new()),
            accounts: [client.did.clone(), vta.did.clone()].into(),
        });
        // Once the request is out: the other sender's message, then the VTA.
        let mock = tokio::spawn({
            let (mailbox, client_did) = (mailbox.clone(), client.did.clone());
            let vta = Party {
                did: vta.did.clone(),
                seed: vta.seed.clone(),
            };
            async move {
                while mailbox.arrivals(&vta.did, 0).await.unwrap().is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                mailbox
                    .deliver(&client_did, "did:example:other", &frame)
                    .await
                    .unwrap();
                mock_vta(mailbox, vta, party(), client_did, Answer::Faithfully).await;
            }
        });
        let result = Loopback {
            mailbox: mailbox.as_ref(),
            did_resolver: &resolver,
            mediator_did: MEDIATOR_DID,
            timeout: Duration::from_secs(20),
        }
        .fetch_over(
            &credential(&client, &vta),
            "mediator",
            &[LoopbackTransport::DidComm],
        )
        .await;
        mock.abort();
        host.abort();

        assert!(result.is_ok(), "the VTA's reply is taken");
        assert_eq!(look_ups.load(Ordering::SeqCst), 0, "no look-up was made");
        let left = mailbox.arrivals(&client.did, 0).await.unwrap();
        assert_eq!(left.len(), 1, "the other sender's message is left alone");
    }

    /// Reading one message counts against the time the loopback has.
    #[tokio::test]
    async fn a_message_that_takes_too_long_does_not_outlast_the_timeout() {
        let client = party();
        let mailbox = MemMailbox {
            store: Arc::new(crate::store::MemoryStore::new()),
            accounts: HashSet::new(),
        };
        mailbox
            .deliver(&client.did, "did:example:other", "a message")
            .await
            .unwrap();
        let resolver = resolver().await;
        let loopback = Loopback {
            mailbox: &mailbox,
            did_resolver: &resolver,
            mediator_did: MEDIATOR_DID,
            timeout: Duration::from_millis(200),
        };
        let window = ReplyWindow {
            since_ms: 0,
            already_queued: HashSet::new(),
        };
        let waited = tokio::time::timeout(
            Duration::from_secs(10),
            loopback.await_reply(&client.did, window, |_, _| std::future::pending()),
        )
        .await
        .expect("the loopback gives up by itself");
        assert!(matches!(waited, Err(LoopbackError::Failed(_))));
    }

    /// A `contexts/secrets` reply changed after the VTA signed it,
    /// or signed by a DID other than the VTA's, is refused and no bundle comes
    /// out of it, over every transport the loopback uses.
    async fn assert_reply_refused(transport: LoopbackTransport, answer: Answer, says: &str) {
        let run = run(transport, answer, Duration::from_secs(10)).await;
        match &run.result {
            Err(LoopbackError::Failed(why)) => {
                assert!(why.contains(says), "{transport:?} {answer:?}: {why}")
            }
            other => panic!(
                "{transport:?} {answer:?}: the reply must be refused, got {:?}",
                other
                    .as_ref()
                    .map(|(bundle, via)| (bundle.did.clone(), *via))
            ),
        }
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_tampered_didcomm_secrets_reply_is_refused() {
        assert_reply_refused(
            LoopbackTransport::DidComm,
            Answer::Tampered,
            "does not verify",
        )
        .await;
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_didcomm_secrets_reply_signed_by_another_did_is_refused() {
        assert_reply_refused(
            LoopbackTransport::DidComm,
            Answer::SignedByAnother,
            "is signed by",
        )
        .await;
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_tampered_tsp_secrets_reply_is_refused() {
        assert_reply_refused(LoopbackTransport::Tsp, Answer::Tampered, "does not verify").await;
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_tsp_secrets_reply_signed_by_another_did_is_refused() {
        assert_reply_refused(
            LoopbackTransport::Tsp,
            Answer::SignedByAnother,
            "is signed by",
        )
        .await;
    }

    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_didcomm_answer_on_another_thread_is_refused() {
        let run = run(
            LoopbackTransport::DidComm,
            Answer::OffThread,
            Duration::from_secs(5),
        )
        .await;
        // The DIDComm thread matches, so the message is taken, but the Trust
        // Task inside answers another request and is refused.
        assert!(matches!(run.result, Err(LoopbackError::Failed(_))));
    }

    #[cfg(feature = "tsp")]
    #[tokio::test]
    async fn a_tsp_answer_on_another_thread_is_left_alone() {
        let run = run(
            LoopbackTransport::Tsp,
            Answer::OffThread,
            Duration::from_secs(2),
        )
        .await;
        assert!(matches!(run.result, Err(LoopbackError::Failed(_))));
        assert_eq!(
            run.left.len(),
            2,
            "the accept was taken; the unrelated message and the off-thread answer were not"
        );
        assert!(
            run.store
                .tsp_relationship_get(&run.client, &run.vta)
                .await
                .unwrap()
                .is_none(),
            "an exchange that got no answer forgets the relationship, so the next forms it again"
        );
    }

    /// A VTA with no account here is not served by this mediator: the
    /// loopback does not apply, and no account is made for anyone.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn without_a_vta_account_the_loopback_does_not_apply() {
        let (client, vta) = (party(), party());
        let store: Arc<dyn MediatorStore> = Arc::new(crate::store::MemoryStore::new());
        let mailbox = MemMailbox {
            store: store.clone(),
            accounts: HashSet::new(),
        };
        let resolver = resolver().await;
        let result = Loopback {
            mailbox: &mailbox,
            did_resolver: &resolver,
            mediator_did: MEDIATOR_DID,
            timeout: Duration::from_secs(1),
        }
        .fetch_context_secrets(
            &credential(&client, &vta),
            "mediator",
            LoopbackTransport::DidComm,
        )
        .await;
        match result {
            Err(LoopbackError::Unavailable(why)) => {
                assert!(why.contains("the VTA must connect"), "names the fix: {why}");
            }
            other => panic!("expected Unavailable, got {other:?}"),
        }
        assert!(
            !store.account_exists(&did_hash(&client.did)).await.unwrap(),
            "no reply account is made when the loopback does not apply"
        );
    }

    /// The state after a re-provision: the VTA has its account, the new
    /// credential has never connected and has none. The refresh makes the
    /// credential's reply account — admitting only the VTA — and succeeds.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_credential_without_an_account_gets_one_and_the_refresh_succeeds() {
        let (client, vta, stranger) = (party(), party(), party());
        let store: Arc<dyn MediatorStore> = Arc::new(crate::store::MemoryStore::new());
        let mailbox = Arc::new(MemMailbox {
            store: store.clone(),
            accounts: [vta.did.clone()].into(),
        });
        let client_hash = did_hash(&client.did);
        assert!(!store.account_exists(&client_hash).await.unwrap());

        let mock = tokio::spawn(mock_vta(
            mailbox.clone(),
            Party {
                did: vta.did.clone(),
                seed: vta.seed.clone(),
            },
            stranger,
            client.did.clone(),
            Answer::Faithfully,
        ));
        let resolver = resolver().await;
        let result = Loopback {
            mailbox: mailbox.as_ref(),
            did_resolver: &resolver,
            mediator_did: MEDIATOR_DID,
            timeout: Duration::from_secs(10),
        }
        .fetch_over(
            &credential(&client, &vta),
            "mediator",
            &[LoopbackTransport::DidComm],
        )
        .await;
        mock.abort();

        let (bundle, _) = result.expect("the refresh succeeds once the account exists");
        assert_eq!(bundle.did, "did:example:operating");
        assert_eq!(
            store
                .get_did_acl(&client_hash)
                .await
                .unwrap()
                .map(|a| a.to_u64()),
            Some(crate::common::vta_reply_account::reply_account_acls().to_u64()),
            "the credential's account has the reply-account ACLs"
        );
        let admits = |sender: String| {
            let store = store.clone();
            let client_hash = client_hash.clone();
            async move {
                store
                    .delivery_decision(&client_hash, Some(&sender))
                    .await
                    .unwrap()
                    .unwrap()
                    .access_list_allows
            }
        };
        assert!(
            admits(did_hash(&vta.did)).await,
            "the VTA may deliver to it"
        );
        assert!(
            !admits(did_hash(&party().did)).await,
            "nobody else may deliver to it"
        );
    }

    /// A refresh with a credential different from the last one (a rotation or
    /// a re-provision) is not stranded: each credential gets its own reply
    /// account, and the earlier one is left as it was.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_rotated_credential_is_not_stranded() {
        let vta = party();
        let store: Arc<dyn MediatorStore> = Arc::new(crate::store::MemoryStore::new());
        let mailbox = Arc::new(MemMailbox {
            store: store.clone(),
            accounts: [vta.did.clone()].into(),
        });
        let resolver = resolver().await;
        let mut clients = Vec::new();
        for _ in 0..2 {
            let client = party();
            let mock = tokio::spawn(mock_vta(
                mailbox.clone(),
                Party {
                    did: vta.did.clone(),
                    seed: vta.seed.clone(),
                },
                party(),
                client.did.clone(),
                Answer::Faithfully,
            ));
            let result = Loopback {
                mailbox: mailbox.as_ref(),
                did_resolver: &resolver,
                mediator_did: MEDIATOR_DID,
                timeout: Duration::from_secs(10),
            }
            .fetch_over(
                &credential(&client, &vta),
                "mediator",
                &[LoopbackTransport::DidComm],
            )
            .await;
            mock.abort();
            result.expect("each credential's refresh succeeds");
            clients.push(client);
        }
        for client in &clients {
            assert!(store.account_exists(&did_hash(&client.did)).await.unwrap());
        }
    }

    #[cfg(all(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn a_classical_vta_is_reached_over_didcomm_when_tsp_gets_no_answer() {
        let run = run_n(
            &[LoopbackTransport::Tsp, LoopbackTransport::DidComm],
            Answer::DidCommOnly,
            Duration::from_secs(1),
            1,
        )
        .await;
        assert_fetched(&run, LoopbackTransport::DidComm);
    }

    /// A VTA that opts in to hybrid post-quantum DIDComm: X25519 plus
    /// ML-KEM-768 in `keyAgreement` and the `pq-hybrid` accept profile.
    #[cfg(all(feature = "didcomm", feature = "post-quantum"))]
    fn post_quantum_vta() -> (String, Value) {
        use affinidi_secrets_resolver::secrets::Secret;
        let did = "did:example:pq-vta".to_string();
        let x = Secret::generate_x25519(Some(&format!("{did}#key-1")), None).unwrap();
        let pq = Secret::generate_ml_kem_768(Some(&format!("{did}#key-2")), None);
        let vm = |s: &Secret| {
            json!({
                "id": s.id, "type": "Multikey", "controller": did,
                "publicKeyMultibase": s.get_public_keymultibase().unwrap(),
            })
        };
        let doc = json!({
            "id": did,
            "verificationMethod": [vm(&x), vm(&pq)],
            "keyAgreement": [x.id, pq.id],
            "service": [{
                "id": format!("{did}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": {
                    "uri": MEDIATOR_DID,
                    "accept": ["didcomm/v2;env=pq-hybrid", "didcomm/v2"],
                },
            }],
        });
        (did, doc)
    }

    /// The loopback against [`post_quantum_vta`] over `transports`: its
    /// outcome and what reached the VTA's queue.
    #[cfg(all(feature = "didcomm", feature = "post-quantum"))]
    async fn against_a_post_quantum_vta(
        transports: &[LoopbackTransport],
    ) -> (
        Result<(DidSecretsBundle, LoopbackTransport), LoopbackError>,
        Vec<(String, String)>,
    ) {
        let client = party();
        let (vta_did, doc) = post_quantum_vta();
        let mut resolver = resolver().await;
        resolver.add_example_did(&doc.to_string()).unwrap();
        let mailbox = MemMailbox {
            store: Arc::new(crate::store::MemoryStore::new()),
            accounts: [client.did.clone(), vta_did.clone()].into(),
        };
        let credential = CredentialBundle {
            did: client.did.clone(),
            private_key_multibase: client.seed.clone(),
            vta_did: vta_did.clone(),
            vta_url: None,
        };
        let result = Loopback {
            mailbox: &mailbox,
            did_resolver: &resolver,
            mediator_did: MEDIATOR_DID,
            timeout: Duration::from_secs(1),
        }
        .fetch_over(&credential, "mediator", transports)
        .await;
        let queued = mailbox.arrivals(&vta_did, 0).await.unwrap();
        (result, queued)
    }

    #[cfg(all(feature = "didcomm", feature = "post-quantum", feature = "tsp"))]
    #[tokio::test]
    async fn didcomm_named_for_a_post_quantum_vta_is_refused_not_downgraded() {
        let (result, queued) =
            against_a_post_quantum_vta(&[LoopbackTransport::DidComm, LoopbackTransport::Tsp]).await;
        match result {
            Err(LoopbackError::Failed(reason)) => {
                assert!(reason.contains("post-quantum key"), "{reason}");
                assert!(reason.contains("vta_loopback_transport"), "{reason}");
            }
            other => panic!("expected a refusal, got {:?}", other.err()),
        }
        assert!(queued.is_empty(), "nothing was sent to the VTA");
    }

    #[cfg(all(feature = "didcomm", feature = "post-quantum", feature = "tsp"))]
    #[tokio::test]
    async fn a_failed_tsp_leg_to_a_post_quantum_vta_does_not_fall_back_to_didcomm() {
        let (result, queued) =
            against_a_post_quantum_vta(&[LoopbackTransport::Tsp, LoopbackTransport::DidComm]).await;
        match result {
            Err(LoopbackError::Failed(reason)) => {
                assert!(reason.contains("not retried over DIDComm"), "{reason}")
            }
            other => panic!("expected the TSP failure, got {:?}", other.err()),
        }
        assert!(
            queued
                .iter()
                .all(|(_, body)| !body.trim_start().starts_with('{')),
            "no DIDComm message reached the VTA"
        );
    }

    #[cfg(feature = "didcomm")]
    fn vta_doc(didcomm: Option<&str>, tsp: Option<&str>) -> Document {
        let mut service = Vec::new();
        if let Some(m) = didcomm {
            service.push(json!({
                "id": "did:example:vta#didcomm", "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": m, "accept": ["didcomm/v2"] }],
            }));
        }
        if let Some(m) = tsp {
            service.push(json!({
                "id": "did:example:vta#tsp", "type": "TSPTransport", "serviceEndpoint": m,
            }));
        }
        serde_json::from_value(json!({ "id": "did:example:vta", "service": service })).unwrap()
    }

    #[cfg(feature = "didcomm")]
    #[test]
    fn the_transports_are_the_ones_routed_through_this_mediator() {
        use LoopbackTransport::*;
        let other = "did:example:another-mediator";
        let pick = |d, t, prefers_tsp| choose_transports(&vta_doc(d, t), MEDIATOR_DID, prefers_tsp);
        assert_eq!(pick(None, None, true), vec![]);
        assert_eq!(pick(Some(other), Some(other), true), vec![]);
        assert_eq!(pick(Some(MEDIATOR_DID), None, true), vec![DidComm]);
        #[cfg(feature = "tsp")]
        {
            // Both: the preferred first, the other as the fallback.
            assert_eq!(
                pick(Some(MEDIATOR_DID), Some(MEDIATOR_DID), true),
                vec![Tsp, DidComm]
            );
            assert_eq!(
                pick(Some(MEDIATOR_DID), Some(MEDIATOR_DID), false),
                vec![DidComm, Tsp]
            );
            assert_eq!(pick(Some(other), Some(MEDIATOR_DID), false), vec![Tsp]);
        }
        assert_eq!(
            choose_transports(&vta_doc(Some(MEDIATOR_DID), None), "", true),
            vec![]
        );
    }
}
