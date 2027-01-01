/// Refuse delivery without saying why.
///
/// The reasons a message is not delivered to a local recipient — no such
/// account here, the recipient may not receive, its access list blocked this
/// sender, it does not accept anonymous or forwarded messages — are each a fact
/// about *another* DID. Answering them apart lets a sender enumerate which DIDs
/// this mediator serves and probe their access lists, one refusal at a time.
///
/// So every one of them returns this. The specific reason is logged against the
/// session, so an operator keeps full diagnostics and only the sender is told
/// nothing.
///
/// The same reasoning the challenge path already applies, where an unknown DID
/// is refused identically to a blocked one, and the same answer the TSP
/// delivery path gives. Spec Rev 3 §3.7 requires it of TSP; nothing requires it
/// of DIDComm, but the leak is identical and so is the fix, and a mediator that
/// closed it on one protocol and left it open on the other would simply be
/// probed over the other.
///
/// This refuses rather than acknowledging. A uniform *success* would conceal
/// the reason equally well and is the stricter reading of §3.7, but it would
/// tell a sender its message was accepted when it was dropped — the failure
/// R1.1 exists to prevent, and the one this repository treats as the most
/// consequential lie a transport can tell.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) fn delivery_refused(
    session: &Session,
    message_id: Option<String>,
    reason: &str,
) -> MediatorError {
    tracing::warn!(
        session = %session.session_id,
        // It can quote an address or a DID out of someone's DID document.
        reason = %affinidi_messaging_mediator_common::tasks::forwarding::peer_text::sanitize(reason),
        "delivery refused; the sender is told only that it was refused"
    );
    MediatorError::problem(
        error_codes::DELIVERY_REFUSED,
        &session.session_id,
        message_id,
        ProblemReportSorter::Error,
        ProblemReportScope::Protocol,
        "delivery.refused",
        "Message not accepted for delivery",
        vec![],
        StatusCode::FORBIDDEN,
    )
}

/// The DID that authenticated a message the mediator unpacked, checked
/// against the message's `from`.
///
/// A message is authenticated by a verified JWS signer (`sign_from`) or by its
/// authcrypt sender (`encrypted_from_kid`), each a key id `did#fragment`. It is
/// refused when those two name different DIDs, when `from` names a DID other
/// than the authenticated one, or when `from` is set but nothing authenticated
/// the message. Returns the authenticated DID, or `None` for an anonymous
/// message without a `from`.
#[cfg(feature = "didcomm")]
pub(crate) fn authenticated_sender(
    msg: &Message,
    metadata: &UnpackMetadata,
) -> Result<Option<String>, SenderRejection> {
    fn key_did(kid: &str) -> Result<&str, SenderRejection> {
        match kid.split_once('#') {
            Some((did, fragment)) if !did.is_empty() && !fragment.is_empty() => Ok(did),
            _ => Err(SenderRejection::KidNotDidUrl(kid.to_string())),
        }
    }

    let signer = metadata.sign_from.as_deref().map(key_did).transpose()?;
    let encrypter = match metadata.encrypted_from_kid.as_deref() {
        Some(kid) if metadata.authenticated => Some(key_did(kid)?),
        _ => None,
    };
    let sender = match (signer, encrypter) {
        (Some(signer), Some(encrypter)) if signer != encrypter => {
            return Err(SenderRejection::SignerNotEncrypter {
                signer: signer.to_string(),
                encrypter: encrypter.to_string(),
            });
        }
        (signer, encrypter) => signer.or(encrypter),
    };

    match (msg.from.as_deref(), sender) {
        (Some(from), Some(sender)) if from == sender => Ok(Some(sender.to_string())),
        (Some(from), Some(sender)) => Err(SenderRejection::FromNotSender {
            from: from.to_string(),
            sender: sender.to_string(),
        }),
        (Some(from), None) => Err(SenderRejection::FromUnbacked(from.to_string())),
        (None, sender) => Ok(sender.map(str::to_string)),
    }
}

/// Why [`authenticated_sender`] refused a message. `Display` is the text the
/// sender is told; [`Self::log_text`] is the same with DIDs hashed.
#[cfg(feature = "didcomm")]
#[derive(Debug)]
pub(crate) enum SenderRejection {
    KidNotDidUrl(String),
    SignerNotEncrypter { signer: String, encrypter: String },
    FromNotSender { from: String, sender: String },
    FromUnbacked(String),
}

#[cfg(feature = "didcomm")]
impl SenderRejection {
    fn render(&self, show: impl Fn(&str) -> String) -> String {
        match self {
            Self::KidNotDidUrl(kid) => format!("sender key id {:?} is not a DID URL", show(kid)),
            Self::SignerNotEncrypter { signer, encrypter } => format!(
                "signer ({}) and authcrypt sender ({}) are different DIDs",
                show(signer),
                show(encrypter)
            ),
            Self::FromNotSender { from, sender } => format!(
                "message `from` ({}) does not match the authenticated sender ({})",
                show(from),
                show(sender)
            ),
            Self::FromUnbacked(from) => format!(
                "message `from` ({}) is not backed by a signature or authcrypt",
                show(from)
            ),
        }
    }

    /// The refusal for logs: every DID shown as its DID hash.
    pub(crate) fn log_text(&self) -> String {
        self.render(|did| affinidi_messaging_mediator_common::did_identity::did_hash(did))
    }
}

#[cfg(feature = "didcomm")]
impl std::fmt::Display for SenderRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(|did| did.to_string()))
    }
}

#[cfg(feature = "didcomm")]
use self::protocols::ping;
#[cfg(feature = "didcomm")]
use self::protocols::trust_tasks;
#[cfg(feature = "didcomm")]
use crate::SharedData;
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use crate::common::session::Session;
#[cfg(feature = "didcomm")]
use crate::didcomm_compat;
use crate::error_codes;
#[cfg(feature = "didcomm")]
use crate::messages::protocols::discover_features;
#[cfg(feature = "didcomm")]
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
#[cfg(feature = "didcomm")]
use affinidi_messaging_didcomm::message::Message;
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use affinidi_messaging_mediator_common::errors::MediatorError;
#[cfg(feature = "didcomm")]
use affinidi_messaging_sdk::messages::compat::{PackEncryptedMetadata, UnpackMetadata};
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use affinidi_messaging_sdk::messages::problem_report::{ProblemReportScope, ProblemReportSorter};
#[cfg(feature = "didcomm")]
use affinidi_messaging_sdk::messages::{
    known::MessageType as SDKMessageType, problem_report::ProblemReport,
};
#[cfg(feature = "didcomm")]
use affinidi_secrets_resolver::SecretsResolver;
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use http::StatusCode;
#[cfg(feature = "didcomm")]
use protocols::{message_pickup, routing};
pub(crate) mod client_delete;
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub(crate) mod delivery_gate;
#[cfg(feature = "didcomm")]
pub mod error_response;
pub mod inbound;
#[cfg(feature = "didcomm-v1")]
pub mod inbound_v1;
#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub mod protocols;
pub(crate) mod queue_limits;
pub(crate) mod store;
#[cfg(feature = "didcomm-v1")]
pub mod v1_mediation;

#[cfg(feature = "didcomm")]
struct MessageType(SDKMessageType);

/// Helps with parsing the message type and handling higher level protocols.
/// NOTE:
///   Not all Message Types need to be handled as a protocol.
#[cfg(feature = "didcomm")]
impl MessageType {
    pub(crate) async fn process(
        &self,
        message: &Message,
        state: &SharedData,
        session: &Session,
        metadata: &UnpackMetadata,
    ) -> Result<ProcessMessageResponse, MediatorError> {
        match self.0 {
            SDKMessageType::TrustPing => ping::process(
                message,
                session,
                &state.config.mediator_did,
                state.clock.unix_secs(),
            ),
            SDKMessageType::TrustTaskEnvelope => {
                trust_tasks::process(message, state, session, metadata).await
            }
            SDKMessageType::MessagePickupStatusRequest => {
                message_pickup::status_request(message, state, session).await
            }
            SDKMessageType::MessagePickupStatusResponse => Err(MediatorError::problem(
                error_codes::FEATURE_NOT_IMPLEMENTED,
                &session.session_id,
                Some(message.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "Mediator does not process Message Pickup status responses",
                vec![],
                StatusCode::NOT_IMPLEMENTED,
            )),
            SDKMessageType::MessagePickupDeliveryRequest => {
                message_pickup::delivery_request(message, state, session).await
            }
            SDKMessageType::MessagePickupMessagesReceived => {
                message_pickup::messages_received(message, state, session).await
            }
            SDKMessageType::MessagePickupLiveDeliveryChange => {
                message_pickup::toggle_live_delivery(message, state, session).await
            }
            SDKMessageType::AffinidiAuthenticate => Err(MediatorError::problem(
                error_codes::FEATURE_NOT_IMPLEMENTED,
                &session.session_id,
                Some(message.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "Authentication must use the /authenticate endpoint, not the message handler",
                vec![],
                StatusCode::BAD_REQUEST,
            )),
            SDKMessageType::AffinidiAuthenticateRefresh => Err(MediatorError::problem(
                error_codes::FEATURE_NOT_IMPLEMENTED,
                &session.session_id,
                Some(message.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "Authentication refresh must use the /authenticate/refresh endpoint, not the message handler",
                vec![],
                StatusCode::BAD_REQUEST,
            )),
            SDKMessageType::ForwardRequest => {
                routing::process(message, metadata, state, session).await
            }
            SDKMessageType::ProblemReport => Err(MediatorError::problem(
                error_codes::FEATURE_NOT_IMPLEMENTED,
                &session.session_id,
                Some(message.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "Mediator does not process inbound Problem Report messages",
                vec![],
                StatusCode::NOT_IMPLEMENTED,
            )),
            SDKMessageType::DiscoverFeaturesQueries => {
                discover_features::process(message, session, state)
            }
            SDKMessageType::DiscoverFeaturesDisclose => Err(MediatorError::problem(
                error_codes::DISCLOSE_NOT_READ,
                &session.session_id,
                Some(message.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "Mediator does not process Discover Features disclosure responses",
                vec![],
                StatusCode::NOT_IMPLEMENTED,
            )),
            SDKMessageType::Other(ref type_) => Err(MediatorError::problem_with_log(
                error_codes::FEATURE_NOT_IMPLEMENTED,
                &session.session_id,
                Some(message.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "Unsupported message type: {1}",
                vec![crate::log_events::sender_text(type_)],
                StatusCode::NOT_IMPLEMENTED,
                format!(
                    "Unsupported message type: {}",
                    crate::log_events::sender_text(type_)
                ),
            )),
        }
    }
}

/// What handling a DIDComm message addressed to the mediator produced, and so
/// what [`store::store_message`] does with it.
#[derive(Debug)]
#[cfg_attr(not(feature = "didcomm"), allow(dead_code))]
pub(crate) enum ProcessMessageResponse {
    /// A reply the mediator authored, packed for and stored in the inbox of
    /// each of its recipients (and live-pushed where a socket is live).
    #[cfg(feature = "didcomm")]
    Reply(Box<Message>),
    /// A reply packed for the session's own DID and returned to the caller —
    /// the REST body, or a live push — but never stored.
    #[cfg(feature = "didcomm")]
    EphemeralReply {
        message: Box<Message>,
        /// Push to a socket that has not enabled live delivery as well.
        force_live_delivery: bool,
        /// Stored messages this reply hands to their recipient (a Message
        /// Pickup `delivery`). Recorded — stamped delivered, reported
        /// `delivered` — only once the reply is packed and handed to a
        /// transport, never by the handler that built it (R1.1); see
        /// [`crate::after_write`].
        handed_over: Option<crate::after_write::HandedOver>,
    },
    /// The message was a forward, accepted for delivery or relay: nothing to
    /// store and nothing to answer.
    Forwarded,
    /// The handler produced nothing to send (a ping that asked for no
    /// response, a Trust Task ping answered with silence). A success:
    /// `InboundMessageResponse::Empty` over REST, no frame over a WebSocket.
    Nothing,
}

/// Options for packing a message
#[cfg(feature = "didcomm")]
#[derive(Debug)]
pub struct PackOptions {
    /// The most key-agreement keys a recipient may publish for the mediator to
    /// encrypt a message to it ().
    pub to_keys_per_recipient_limit: usize,
    /// If true, then will repack the message for the next recipient if possible
    pub forward: bool,
}

#[cfg(feature = "didcomm")]
impl Default for PackOptions {
    fn default() -> Self {
        PackOptions {
            to_keys_per_recipient_limit: 100,
            forward: true,
        }
    }
}

#[cfg(feature = "didcomm")]
pub(crate) trait MessageHandler {
    /// Processes an incoming message, determines any additional actions to take
    /// Returns a message to store and deliver if necessary
    async fn process(
        &self,
        state: &SharedData,
        session: &Session,
        metadata: &UnpackMetadata,
    ) -> Result<ProcessMessageResponse, MediatorError>;

    /// Uses the incoming unpack metadata to determine best way to pack the message
    #[allow(clippy::too_many_arguments)]
    async fn pack<S>(
        &self,
        session_id: &str,
        to_did: &str,
        mediator_did: &str,
        metadata: &UnpackMetadata,
        secrets_resolver: &S,
        did_resolver: &DIDCacheClient,
        pack_options: &PackOptions,
    ) -> Result<(String, PackEncryptedMetadata), MediatorError>
    where
        S: SecretsResolver;
}

#[cfg(feature = "didcomm")]
impl MessageHandler for Message {
    async fn process(
        &self,
        state: &SharedData,
        session: &Session,
        metadata: &UnpackMetadata,
    ) -> Result<ProcessMessageResponse, MediatorError> {
        let msg_type = MessageType(self.typ.as_str().parse::<SDKMessageType>().map_err(|err| {
            MediatorError::MediatorError(
                error_codes::MESSAGE_TYPE_INCORRECT,
                session.session_id.to_string(),
                Some(self.id.clone()),
                Box::new(ProblemReport::new(
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.type.incorrect".into(),
                    "Unexpected message type: {1}. Reason: {2}".into(),
                    vec![
                        crate::log_events::sender_text(&self.typ),
                        crate::log_events::sender_text(&err),
                    ],
                    None,
                )),
                StatusCode::BAD_REQUEST.as_u16(),
                format!(
                    "Unexpected message type: {}. Reason: {}",
                    crate::log_events::sender_text(&self.typ),
                    crate::log_events::sender_text(&err)
                ),
            )
        })?);

        // Check if message expired
        let now = state.clock.unix_secs();
        if let Some(expires) = self.expires_time
            && expires <= now
        {
            return Err(MediatorError::MediatorError(
                error_codes::MESSAGE_EXPIRED,
                session.session_id.to_string(),
                Some(self.id.clone()),
                Box::new(ProblemReport::new(
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.expired".into(),
                    "Message has expired: {1}".into(),
                    vec![expires.to_string()],
                    None,
                )),
                StatusCode::BAD_REQUEST.as_u16(),
                "Message has expired".to_string(),
            ));
        }

        msg_type
            .process(self, state, session, metadata)
            .await
            .map_err(|e| e.threaded_to(&self.id))
    }

    async fn pack<S>(
        &self,
        session_id: &str,
        to_did: &str,
        _mediator_did: &str,
        metadata: &UnpackMetadata,
        secrets_resolver: &S,
        did_resolver: &DIDCacheClient,
        pack_options: &PackOptions,
    ) -> Result<(String, PackEncryptedMetadata), MediatorError>
    where
        S: SecretsResolver,
    {
        // Resolved for the key-count check; the cache serves pack_encrypted's own lookup.
        let to_doc = did_resolver.resolve(to_did).await.map_err(|e| {
            MediatorError::MediatorError(
                error_codes::DID_RESOLVE_ERROR,
                session_id.to_string(),
                Some(self.id.clone()),
                Box::new(ProblemReport::new(
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "did.resolve".into(),
                    "DID ({1}) couldn't be resolved: {2}".into(),
                    vec![to_did.to_string(), e.to_string()],
                    None,
                )),
                StatusCode::BAD_REQUEST.as_u16(),
                affinidi_messaging_mediator_common::log_pseudonym::redact_did_in(
                    &format!("DID ({to_did}) couldn't be resolved: {e}"),
                    to_did,
                ),
            )
        })?;

        // A recipient that publishes more key-agreement keys than the limit
        // would make every reply encrypt to all of them.
        if let Some(key_count) =
            key_agreement_over_limit(&to_doc.doc, pack_options.to_keys_per_recipient_limit)
        {
            return Err(MediatorError::MediatorError(
                error_codes::MESSAGE_PACK_ERROR,
                session_id.to_string(),
                Some(self.id.clone()),
                Box::new(ProblemReport::new(
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.pack".into(),
                    "Couldn't pack DIDComm message: recipient ({1}) publishes {2} key-agreement keys, more than the limit of {3}".into(),
                    vec![
                        to_did.to_string(),
                        key_count.to_string(),
                        pack_options.to_keys_per_recipient_limit.to_string(),
                    ],
                    None,
                )),
                StatusCode::BAD_REQUEST.as_u16(),
                format!(
                    "Couldn't pack DIDComm message: recipient ({}) publishes {key_count} \
                     key-agreement keys, more than the limit of {}",
                    affinidi_messaging_mediator_common::log_pseudonym::of_did(to_did),
                    pack_options.to_keys_per_recipient_limit
                ),
            ));
        }

        if metadata.encrypted {
            // Respond with an encrypted message
            let a = match didcomm_compat::pack_encrypted(
                self,
                to_did,
                self.from.as_deref(),
                did_resolver,
                secrets_resolver,
            )
            .await
            {
                Ok(msg) => msg,
                Err(e) => {
                    return Err(MediatorError::MediatorError(
                        error_codes::MESSAGE_PACK_ERROR,
                        session_id.to_string(),
                        Some(self.id.clone()),
                        Box::new(ProblemReport::new(
                            ProblemReportSorter::Error,
                            ProblemReportScope::Protocol,
                            "message.pack".into(),
                            "Couldn't pack DIDComm message: {1}".into(),
                            vec![e.to_string()],
                            None,
                        )),
                        StatusCode::BAD_REQUEST.as_u16(),
                        affinidi_messaging_mediator_common::log_pseudonym::redact_did_in(
                            &format!("Couldn't pack DIDComm message: {e}"),
                            to_did,
                        ),
                    ));
                }
            };

            Ok(a)
        } else {
            Err(MediatorError::problem(
                error_codes::FEATURE_NOT_IMPLEMENTED,
                session_id,
                Some(self.id.to_string()),
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "me.not_implemented",
                "Mediator only supports encrypted message packing",
                vec![],
                StatusCode::NOT_IMPLEMENTED,
            ))
        }
    }
}

/// The number of key-agreement keys `doc` publishes, when that is more than
/// `limit`. Read from the length of the parsed list: no id is copied, so the
/// check costs the same however many keys the document lists.
#[cfg(feature = "didcomm")]
fn key_agreement_over_limit(doc: &affinidi_did_common::Document, limit: usize) -> Option<usize> {
    let count = doc.key_agreement.len();
    (count > limit).then_some(count)
}

#[cfg(all(test, feature = "didcomm"))]
mod key_limit_tests {
    use super::key_agreement_over_limit;

    fn doc_with_keys(n: usize) -> affinidi_did_common::Document {
        let ids: Vec<String> = (0..n)
            .map(|i| format!("did:example:alice#key-{i}"))
            .collect();
        serde_json::from_value(serde_json::json!({
            "id": "did:example:alice",
            "keyAgreement": ids,
        }))
        .expect("document")
    }

    #[test]
    fn a_recipient_over_the_key_limit_is_counted_and_refused() {
        assert_eq!(key_agreement_over_limit(&doc_with_keys(0), 2), None);
        assert_eq!(key_agreement_over_limit(&doc_with_keys(2), 2), None);
        assert_eq!(key_agreement_over_limit(&doc_with_keys(3), 2), Some(3));
        assert_eq!(
            key_agreement_over_limit(&doc_with_keys(500), 100),
            Some(500)
        );
    }
}

#[cfg(test)]
#[cfg(feature = "didcomm")]
mod delivery_refusal_tests {
    use super::delivery_refused;
    use crate::common::session::Session;

    fn session() -> Session {
        Session {
            did: "did:example:alice".to_string(),
            session_id: "test-session".to_string(),
            ..Default::default()
        }
    }

    /// The logged reason can quote a DID document: it stays on one line.
    #[test]
    fn a_refusal_reason_is_logged_on_one_line() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Capture(Arc<Mutex<Vec<u8>>>);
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
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            super::delivery_refused(&session(), None, "relays to (https://peer/\nnext line)");
        });
        let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(logs.lines().count(), 1, "{logs}");
        assert!(logs.contains("(https://peer/\\nnext line)"), "{logs}");
    }

    /// Every reason a delivery is refused must look the same to the sender.
    ///
    /// Each reason is a fact about another DID — whether it is hosted here,
    /// what its access list says, whether it accepts anonymous or forwarded
    /// messages. Answering them apart lets a sender enumerate the mediator's
    /// accounts and probe their ACLs one refusal at a time.
    ///
    /// Asserted here because this is where the property lives: every refusal
    /// across the direct, forwarded and v1 paths goes through this one helper,
    /// which ignores its reason when building the response.
    #[test]
    fn every_reason_produces_the_same_response() {
        let reasons = [
            "direct-delivery recipient is not known on this mediator",
            "recipient is not authorized to receive messages through this mediator",
            "delivery blocked by the recipient's access list",
            "recipient is not accepting anonymous messages",
            "recipient is not accepting forwarded messages",
            "no local account is bound to that DIDComm v1 routing key",
        ];

        let rendered: Vec<String> = reasons
            .iter()
            .map(|r| format!("{:?}", delivery_refused(&session(), None, r)))
            .collect();

        for other in &rendered[1..] {
            assert_eq!(
                &rendered[0], other,
                "refusals must be indistinguishable to the sender"
            );
        }

        for reason in reasons {
            assert!(
                !rendered[0].contains(reason),
                "the response leaked the reason: {reason}"
            );
        }
    }

    /// A message id is carried through — it identifies the sender's *own*
    /// message, so returning it reveals nothing about a third party and lets a
    /// legitimate sender correlate the refusal with what it sent.
    #[test]
    fn the_senders_own_message_id_is_still_returned() {
        let with_id = format!(
            "{:?}",
            delivery_refused(&session(), Some("msg-1".to_string()), "any reason")
        );
        assert!(with_id.contains("msg-1"));
    }
}

#[cfg(test)]
#[cfg(feature = "didcomm")]
mod authenticated_sender_tests {
    use super::{Message, UnpackMetadata, authenticated_sender};

    fn message_from(from: Option<&str>) -> Message {
        let mut builder = Message::build(
            "m".to_string(),
            "https://didcomm.org/routing/2.0/forward".to_string(),
            serde_json::json!({}),
        );
        if let Some(from) = from {
            builder = builder.from(from.to_string());
        }
        builder.finalize()
    }

    fn authcrypt_meta(kid: &str) -> UnpackMetadata {
        let mut meta = UnpackMetadata::default();
        meta.authenticated = true;
        meta.encrypted_from_kid = Some(kid.to_string());
        meta
    }

    #[test]
    fn from_matching_the_authcrypt_sender_is_the_sender() {
        let sender = authenticated_sender(
            &message_from(Some("did:example:alice")),
            &authcrypt_meta("did:example:alice#key-1"),
        );
        assert_eq!(sender.unwrap().as_deref(), Some("did:example:alice"));
    }

    /// Mallory authenticates as herself but names Alice — whom the next hop's
    /// access list admits — in `from`. Refused, so the forward is never
    /// attributed to Alice.
    #[test]
    fn from_naming_another_did_is_refused() {
        assert!(
            authenticated_sender(
                &message_from(Some("did:example:alice")),
                &authcrypt_meta("did:example:mallory#key-1"),
            )
            .is_err()
        );
    }

    #[test]
    fn from_on_an_anonymous_message_is_refused() {
        assert!(
            authenticated_sender(
                &message_from(Some("did:example:alice")),
                &UnpackMetadata::default()
            )
            .is_err()
        );
    }

    #[test]
    fn anonymous_message_without_from_has_no_sender() {
        assert_eq!(
            authenticated_sender(&message_from(None), &UnpackMetadata::default()).unwrap(),
            None
        );
    }

    #[test]
    fn signer_and_authcrypt_sender_must_agree() {
        let mut meta = authcrypt_meta("did:example:mallory#key-1");
        meta.sign_from = Some("did:example:alice#key-2".to_string());
        assert!(authenticated_sender(&message_from(Some("did:example:alice")), &meta).is_err());
    }

    #[test]
    fn signer_alone_is_the_sender() {
        let mut meta = UnpackMetadata::default();
        meta.sign_from = Some("did:example:alice#key-2".to_string());
        assert_eq!(
            authenticated_sender(&message_from(Some("did:example:alice")), &meta)
                .unwrap()
                .as_deref(),
            Some("did:example:alice")
        );
    }

    /// The sender is told the DIDs; the log line carries only their hashes.
    #[test]
    fn sender_rejection_logs_hashes_not_dids() {
        let meta = authcrypt_meta("did:example:mallory#key-1");
        let err = authenticated_sender(&message_from(Some("did:example:alice")), &meta)
            .expect_err("from and authcrypt sender differ");
        assert!(err.to_string().contains("did:example:alice"));
        let log = err.log_text();
        assert!(!log.contains("did:example"), "{log}");
        assert!(
            log.contains(&affinidi_messaging_mediator_common::did_identity::did_hash(
                "did:example:mallory"
            ))
        );
    }

    #[test]
    fn sender_key_id_without_fragment_is_refused() {
        assert!(
            authenticated_sender(
                &message_from(Some("did:example:alice")),
                &authcrypt_meta("did:example:alice"),
            )
            .is_err()
        );
    }
}
