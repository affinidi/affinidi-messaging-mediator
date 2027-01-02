//! The Trust Task acceptance checks that run before any handler.
//!
//! Every served task arrives type-erased (`TrustTask<Value>`) and is routed by
//! URI in [`super::trust_tasks::consume`], so the framework's typed
//! `consume_inbound` pipeline cannot be applied per handler. This module runs
//! the same §7.2 checks, in the same order, against the erased document:
//!
//! 1. **freshness** — the document inside its acceptance window; a task whose
//!    spec requires a proof or `issuedAt` gets the consequential bound: five
//!    minutes after `issuedAt`, or until a stated `expiresAt` up to thirty days
//!    after it;
//! 2. **identity** — an in-band `issuer` must be the transport-authenticated
//!    sender, never someone else;
//! 3. **proof** — a present `proof` must verify against the issuer's DID
//!    document, with a key the issuer lists for `authentication` or
//!    `assertionMethod`;
//! 4. **spec policy** — the per-type presence rules (`proofRequired`,
//!    `issuedAtRequired`, `recipientRequired`) from the generated registry.
//!
//! Duplicate-execution (replay) protection is a separate, store-backed step.
//!
//! Whether a failed check refuses the task or only logs it is
//! [`TrustTaskVerification`]: `enforce` (the default) refuses it; `warn`, an
//! explicit opt-out for deployments whose clients do not sign yet, only logs it.

// The handlers here are written against the 0.1 types of the `messaging/*`
// and `audit/list` tasks, which `trust-tasks-rs` marks superseded by 0.2
// (dtgwg-trust-tasks-tf#921). The tasks that have a 0.2 version serve it
// beside 0.1 through these same handlers (`trust_task_versions` lists them and
// maps the documents); the 0.1 types stay until 0.1 is withdrawn.
#![allow(deprecated)]

use std::sync::Arc;
use std::time::SystemTime;

use affinidi_data_integrity::VerifyOptions;
use affinidi_data_integrity::crypto_suites::CryptoSuite;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_mediator_common::errors::MediatorError;
use affinidi_messaging_mediator_common::store::TrustTaskClaim;
use http::StatusCode;
use serde_json::Value;
use trust_tasks_proof::affinidi::{CachedDidResolver, Verifier};
use trust_tasks_rs::{DEFAULT_MAX_AGE, FreshnessPolicy, SpecPolicy, TrustTask, document_digest};

use crate::SharedData;
use crate::common::config::TrustTaskVerification;
use crate::common::session::Session;
use crate::did_refresh::REFRESH_COOLDOWN;
use crate::messages::protocols::trust_tasks::tt_problem_logged;

/// Why a Trust Task failed acceptance. Each variant maps to one stable
/// problem-report code, so a client can tell a clock problem from a signing
/// problem without parsing prose (R3.7).
#[derive(Debug)]
pub(crate) enum Rejection {
    /// `issuedAt` missing where required, or outside the acceptance window.
    Stale(String),
    /// The in-band `issuer` is not the authenticated sender.
    IdentityMismatch { issuer: String, sender: String },
    /// The signer's DID document could not be looked up now, so the proof was
    /// not checked. Nothing is known against it, and the same document may be
    /// accepted later. The reason is for the log.
    SignerUnresolved(String),
    /// The spec requires a proof and the document carries none.
    ProofRequired,
    /// A proof is present and does not verify.
    ProofInvalid(String),
    /// Any other per-spec presence rule (e.g. `issuedAt`, `recipient`).
    PolicyViolation(String),
    /// This exact document was already executed.
    Duplicate,
    /// A different document already executed under this `id`.
    IdConflict,
    /// The duplicate-execution record could not be consulted.
    RecordUnavailable(String),
}

impl Rejection {
    /// Stable problem-report code for this rejection.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Rejection::Stale(_) => "expired",
            Rejection::IdentityMismatch { .. } => "identityMismatch",
            Rejection::ProofRequired => "proofRequired",
            Rejection::ProofInvalid(_) => "proofInvalid",
            Rejection::SignerUnresolved(_) => "unavailable",
            Rejection::PolicyViolation(_) => "malformedRequest",
            Rejection::Duplicate => "idConflict",
            Rejection::IdConflict => "idConflict",
            Rejection::RecordUnavailable(_) => "unavailable",
        }
    }

    /// HTTP-equivalent status for the problem report: a record that could not
    /// be consulted is retryable (503); everything else is a refusal (403).
    fn status(&self) -> StatusCode {
        match self {
            Rejection::SignerUnresolved(_) | Rejection::RecordUnavailable(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            _ => StatusCode::FORBIDDEN,
        }
    }

    fn metric_reason(&self) -> &'static str {
        match self {
            Rejection::Stale(_) => "stale",
            Rejection::IdentityMismatch { .. } => "identity_mismatch",
            Rejection::ProofRequired => "proof_required",
            Rejection::ProofInvalid(_) => "proof_invalid",
            Rejection::SignerUnresolved(_) => "signer_unresolved",
            Rejection::PolicyViolation(_) => "policy",
            Rejection::Duplicate => "duplicate",
            Rejection::IdConflict => "id_conflict",
            Rejection::RecordUnavailable(_) => "record_unavailable",
        }
    }

    /// [`Self::detail`] for logs: DIDs shown as their hashes, and what an error
    /// quotes from the document or a DID's host on one line (`error_text`).
    fn log_detail(&self) -> String {
        use crate::log_events::error_text;
        use affinidi_messaging_mediator_common::did_identity::did_hash;
        match self {
            Rejection::IdentityMismatch { issuer, sender } => format!(
                "Trust Task issuer {} is not the authenticated sender {}",
                did_hash(issuer),
                did_hash(sender)
            ),
            Rejection::SignerUnresolved(why) => error_text(&format!("{}: {why}", self.detail())),
            other => error_text(&other.detail()),
        }
    }

    fn detail(&self) -> String {
        match self {
            Rejection::Stale(d) => format!("Trust Task is outside its acceptance window: {d}"),
            Rejection::IdentityMismatch { issuer, sender } => {
                format!("Trust Task issuer {issuer} is not the authenticated sender {sender}")
            }
            Rejection::ProofRequired => "this Trust Task type requires a proof".to_string(),
            Rejection::ProofInvalid(d) => format!("Trust Task proof did not verify: {d}"),
            Rejection::SignerUnresolved(_) => {
                "the DID of the Trust Task's signer couldn't be resolved now; try again later"
                    .to_string()
            }
            Rejection::PolicyViolation(d) => format!("Trust Task violates its spec policy: {d}"),
            Rejection::Duplicate => "this Trust Task was already executed".to_string(),
            Rejection::IdConflict => {
                "a different Trust Task was already executed under this id".to_string()
            }
            Rejection::RecordUnavailable(d) => {
                format!("the duplicate-execution record is unavailable: {d}")
            }
        }
    }
}

/// Run the acceptance checks and apply the configured [`TrustTaskVerification`]
/// mode: `Enforce` turns a failure into a problem report; `Warn` logs it,
/// counts it, and lets the task through.
///
/// `sender_did` MUST be the transport-authenticated sender (DIDComm
/// authcrypt/JWS or TSP), exactly as for [`super::trust_tasks::consume`].
pub(crate) async fn accept(
    doc: &TrustTask<Value>,
    raw: &Value,
    policy: SpecPolicy,
    sender_did: &str,
    now: SystemTime,
    state: &SharedData,
    session: &Session,
) -> Result<(), MediatorError> {
    let mode = state.config.security.trust_task_verification;
    // Built once per mediator, not per request (#198).
    let verifier = state.trust_task_keys.verifier(&state.did_resolver);
    // The duplicate-execution claim runs last, and only once every other
    // check has passed: claiming first would burn the id of a document that
    // was then refused, so its corrected resend could never run.
    let outcome = match check(doc, raw, policy, sender_did, now, verifier).await {
        Ok(()) => claim(doc, policy, sender_did, now, state).await,
        Err(rejection) => Err(rejection),
    };
    let Err(rejection) = outcome else {
        return Ok(());
    };

    let mode_label = match mode {
        TrustTaskVerification::Warn => "warn",
        TrustTaskVerification::Enforce => "enforce",
    };
    metrics::counter!(
        "trust_task_acceptance_failures_total",
        "reason" => rejection.metric_reason(),
        "mode" => mode_label,
    )
    .increment(1);

    match mode {
        TrustTaskVerification::Enforce => Err(tt_problem_logged(
            session,
            rejection.code(),
            rejection.detail(),
            rejection.log_detail(),
            rejection.status(),
        )),
        TrustTaskVerification::Warn => {
            tracing::warn!(
                type_uri = %crate::log_events::sender_text(&doc.type_uri),
                sender = %crate::log_events::did_log(sender_did),
                code = rejection.code(),
                "{} — accepted anyway (security.trust_task_verification = \"warn\"); \
                 the default, \"enforce\", refuses it",
                rejection.log_detail()
            );
            Ok(())
        }
    }
}

/// [`accept`] for a task whose acceptance does not bend to
/// [`TrustTaskVerification::Warn`]: every failure refuses it.
///
/// For `messaging/wake/request`, which is accepted from senders that hold no
/// account here: its verified proof is what names the requester the mediator
/// rate-limits and compares with the stored mail's sender, so a request whose
/// proof did not verify has no requester to act for.
pub(crate) async fn accept_strict(
    doc: &TrustTask<Value>,
    raw: &Value,
    policy: SpecPolicy,
    sender_did: &str,
    now: SystemTime,
    state: &SharedData,
    session: &Session,
) -> Result<(), MediatorError> {
    let verifier = state.trust_task_keys.verifier(&state.did_resolver);
    let outcome = match check(doc, raw, policy, sender_did, now, verifier).await {
        Ok(()) => claim(doc, policy, sender_did, now, state).await,
        Err(rejection) => Err(rejection),
    };
    outcome.map_err(|rejection| {
        metrics::counter!(
            "trust_task_acceptance_failures_total",
            "reason" => rejection.metric_reason(),
            "mode" => "enforce",
        )
        .increment(1);
        tt_problem_logged(
            session,
            rejection.code(),
            rejection.detail(),
            rejection.log_detail(),
            rejection.status(),
        )
    })
}

/// The checks themselves, in §7.2 order. First failure wins.
///
/// `doc` is the parsed document; `raw` is the JSON exactly as received, which
/// is what the proof is verified over (see [`proof_verifier`]).
pub(crate) async fn check(
    doc: &TrustTask<Value>,
    raw: &Value,
    policy: SpecPolicy,
    sender_did: &str,
    now: SystemTime,
    verifier: &Verifier,
) -> Result<(), Rejection> {
    // 1. Freshness. A type whose spec requires a proof or `issuedAt` is
    //    consequential: it gets the bounded window and must carry `issuedAt`.
    let freshness = freshness_for(policy);
    doc.validate_freshness(now, &freshness)
        .map_err(|reason| Rejection::Stale(format!("{reason:?}")))?;

    // 2. Identity. The in-band issuer, when present, must be the sender the
    //    transport authenticated; an absent issuer is filled from the transport.
    if let Some(issuer) = doc.issuer.as_deref()
        && !affinidi_messaging_mediator_common::did_identity::same_account(issuer, sender_did)
    {
        return Err(Rejection::IdentityMismatch {
            issuer: issuer.to_string(),
            sender: sender_did.to_string(),
        });
    }

    // 3. Proof, when present. The verifier binds the proof's verification
    //    method to the in-band issuer; the resolver binds it to a signing role.
    if doc.proof.is_some() {
        verifier.verify_raw(raw).await.map_err(|e| {
            let why = e.to_string();
            if signer_unresolved(&why) {
                Rejection::SignerUnresolved(why)
            } else {
                Rejection::ProofInvalid(why)
            }
        })?;
    }

    // 4. Spec policy: presence rules. Runs after verification so a present but
    //    forged proof reports `proof_invalid`, not a presence problem.
    policy.enforce(doc).map_err(|reason| {
        if policy.is_proof_required && doc.proof.is_none() {
            Rejection::ProofRequired
        } else {
            Rejection::PolicyViolation(format!("{reason:?}"))
        }
    })?;

    Ok(())
}

/// A task is consequential when its spec requires a proof or `issuedAt`.
fn is_consequential(policy: SpecPolicy) -> bool {
    policy.is_proof_required || policy.is_issued_at_required
}

/// The acceptance window: bounded for a consequential task (`issuedAt`
/// required; 5 minutes after it, or a stated `expiresAt` clamped to 30 days
/// after it), the framework default otherwise. Discovery advertises what this
/// returns (VTI-TRN-047), so the two cannot drift.
pub(crate) fn freshness_for(policy: SpecPolicy) -> FreshnessPolicy {
    if is_consequential(policy) {
        FreshnessPolicy::consequential()
    } else {
        FreshnessPolicy::default()
    }
}

/// Record a consequential task in the store's duplicate-execution record
/// (Trust Tasks §7.2 item 11). Reads are not recorded: running one twice
/// changes nothing.
///
/// The key is the **authenticated sender** plus the document `id`, hashed — a
/// party can only ever burn its own ids. The record is kept until the end of
/// the acceptance window, which is what [`retention_end`] computes.
async fn claim(
    doc: &TrustTask<Value>,
    policy: SpecPolicy,
    sender_did: &str,
    now: SystemTime,
    state: &SharedData,
) -> Result<(), Rejection> {
    if !is_consequential(policy) {
        return Ok(());
    }
    // No representable end (an instant past what the clock can hold) means
    // no window to keep the record for: refuse rather than run the task
    // unrecorded.
    let retain_until = retention_end(doc, policy, now).ok_or_else(|| {
        Rejection::PolicyViolation(
            "the document's acceptance window has no representable end".into(),
        )
    })?;

    let digest = document_digest(doc)
        .map_err(|e| Rejection::PolicyViolation(format!("document digest: {e}")))?;
    // Keyed on the sender's account, so a did:scid sender's claims do not split
    // across the `?src=` forms it may present; every other DID is unchanged.
    let sender = affinidi_messaging_mediator_common::did_identity::account_did(sender_did);
    let key = sha256::digest(format!("{sender}\n{}", doc.id));
    let verdict = state
        .database
        .trust_task_claim(
            &key,
            digest.as_str(),
            affinidi_time::unix_seconds(retain_until).max(0) as u64,
            affinidi_time::unix_seconds(now).max(0) as u64,
        )
        .await
        .map_err(|e| Rejection::RecordUnavailable(e.to_string()))?;
    match verdict {
        TrustTaskClaim::Fresh => Ok(()),
        TrustTaskClaim::Duplicate => Err(Rejection::Duplicate),
        TrustTaskClaim::Conflict => Err(Rejection::IdConflict),
    }
}

/// Until when the duplicate-execution record for `doc` must be kept: the end
/// of its acceptance window (Trust Tasks §7.2, *Bounding the record*).
///
/// That is `record_expiry`, never anything shorter. With a stated `expiresAt`
/// the freshness check accepts the document until then, up to the policy's
/// expiry horizon (30 days after `issuedAt`), whatever the maximum age; a
/// record capped at `issuedAt` + max age would be dropped while the document
/// is still acceptable, and a replay after that would run twice. The horizon
/// is what stops a producer making the mediator hold a record for longer.
///
/// Instants are compared as instants (`system_time()`), never as the text the
/// producer wrote. `None` when the end lies past what this platform's clock
/// can hold; the caller refuses the task then.
fn retention_end(
    doc: &TrustTask<Value>,
    policy: SpecPolicy,
    now: SystemTime,
) -> Option<SystemTime> {
    let freshness = freshness_for(policy);
    freshness.record_expiry(doc, now).or_else(|| {
        // No `expiresAt` and no maximum age: the framework default. Only a
        // consequential task is recorded, and its policy sets both bounds.
        doc.issued_at
            .as_ref()
            .map_or(now, |at| at.system_time())
            .checked_add(DEFAULT_MAX_AGE)?
            .checked_add(freshness.skew)
    })
}

/// The resolver proofs and mux statements look their signing keys up with.
///
/// `trust-tasks-proof` 0.38's [`CachedDidResolver`] refuses, before calling
/// `client`, a DID naming `localhost` or a loopback, private-network or
/// link-local IP literal. That guards against resolving a DID from an
/// internal network (SSRF). It stays on in both resolver modes: in local mode
/// it repeats the `DIDCacheClient`'s own `HostPolicy::PublicOnly`, and in
/// network mode (`[did_resolver] address` set) it keeps the mediator from
/// asking the resolver service to fetch an internal host on an attacker's
/// behalf, whatever that service's own host policy is.
///
/// A key the cached document does not list for the proof's purpose is looked up
/// once more past the cache, at most once per [`REFRESH_COOLDOWN`] for a DID.
/// That limit lives in the resolver and its clones, so a running mediator makes
/// one, kept in [`TrustTaskKeys`](super::trust_task_sign::TrustTaskKeys): one
/// made for each request would limit nothing.
pub(crate) fn signing_key_resolver(client: DIDCacheClient) -> CachedDidResolver {
    CachedDidResolver::new(Arc::new(client)).with_refresh(REFRESH_COOLDOWN)
}

/// The suites a request's proof, or each member of its proof set, may use:
/// `eddsa`, and with `post-quantum` `mldsa65-jcs-2024` too, so a client's
/// Ed25519 + ML-DSA-65 proof set verifies. A set is all or nothing (Trust Tasks
/// §4.7.4): a member in a suite outside this list fails the whole document.
pub(crate) fn allowed_suites() -> Vec<CryptoSuite> {
    #[allow(unused_mut)]
    let mut suites = vec![CryptoSuite::EddsaJcs2022, CryptoSuite::EddsaRdfc2022];
    #[cfg(feature = "post-quantum")]
    suites.push(CryptoSuite::MlDsa65Jcs2024);
    suites
}

/// The proof verifier: the [`allowed_suites`], over keys the issuer's DID
/// document lists under `authentication` or `assertionMethod`. A `proof` that
/// is a set is verified member by member, all or nothing; a single Ed25519
/// proof from a classical signer is accepted as before. The published-algorithm
/// rule stays off: no spec the mediator serves requires it of its clients.
///
/// It verifies the document **as received** (`verify_raw`), not a
/// re-serialised `TrustTask`: a round trip can normalise `issuedAt` (`+00:00`
/// to `Z`), re-render a number or drop an unknown member, and any of those
/// changes the bytes under the signature. It also binds the proof's
/// verification method to the in-band `issuer` (§4.7/§4.8), and the resolver
/// refuses a key listed only under `keyAgreement`.
pub(crate) fn proof_verifier(resolver: CachedDidResolver) -> Verifier {
    Verifier::with_resolver(Arc::new(resolver))
        .with_options(VerifyOptions::new().with_allowed_suites(allowed_suites()))
}

/// What the errors of [`Verifier`] and [`CachedDidResolver`] put before the
/// reason a key was not obtained, outermost first.
const RESOLVER_ERROR: [&str; 3] = [
    "verification method could not be obtained: ",
    "resolver error: ",
    "verification method unavailable: ",
];
/// The reasons [`CachedDidResolver`] gives: its own deadline, and an error of
/// the DID cache client.
const TOOK_TOO_LONG: &str = "resolving the verificationMethod's DID did not finish in time";
const NOT_RESOLVED: &str = "resolve the verificationMethod's DID: ";
/// How `DIDCacheError` begins when it is an answer about the DID: not found,
/// deactivated, malformed, or a log that does not verify.
const ABOUT_THE_DID: [&str; 4] = [
    "DID error: ",
    "Unsupported DID method: ",
    "Parsing error: ",
    "Agent name error: ",
];
/// The one of these that is not: a did:webvh log names witnesses, and the file
/// with their proofs was not downloaded, so it isn't known whether the log
/// holds.
const WITNESS_PROOFS_NOT_FETCHED: &str = "DID error: Resolution failed: WitnessProofError: \
     Witnesses are configured but witness proofs could not be downloaded: NetworkError: ";

/// Whether `error`, from checking a proof or looking up its key, says only
/// that the signer's DID document could not be had now, so asking again later
/// may help.
///
/// The libraries hand the cache client's typed error on as text, so this reads
/// its `Display` form, always from the start: a DID or its host may have chosen
/// what comes later. An error of the cache client that is not known to be about
/// the DID counts as passing. No proof is accepted on either answer.
///
/// For a did:scid, an older log and witness proofs that could not be downloaded
/// arrive as errors about the DID and stay final. In network mode every error
/// of the resolver service arrives as a transport error and counts as passing.
pub(crate) fn signer_unresolved(error: &str) -> bool {
    let error = RESOLVER_ERROR.iter().fold(error, |error, prefix| {
        error.strip_prefix(prefix).unwrap_or(error)
    });
    if error == TOOK_TOO_LONG {
        return true;
    }
    // Anything else, such as a key the document does not list or a host this
    // mediator does not contact, was decided without asking or from the answer.
    let Some(error) = error.strip_prefix(NOT_RESOLVED) else {
        return false;
    };
    if error.starts_with(WITNESS_PROOFS_NOT_FETCHED) {
        return true;
    }
    if ABOUT_THE_DID.iter().any(|form| error.starts_with(form)) {
        return false;
    }
    // "DID host [<url> ]answered HTTP <status>": the last one is the status,
    // whatever the URL holds. A 404 or 403 is an answer about the DID.
    let answered = error
        .strip_prefix("DID host ")
        .and_then(|e| e.rsplit_once("answered HTTP "))
        .and_then(|(_, status)| status.parse::<u16>().ok());
    answered.is_none_or(|status| status >= 500 || status == 408 || status == 429)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each form of the cache client's error, as the verifier hands it on.
    #[test]
    fn only_a_document_that_could_not_be_had_is_unresolved() {
        use affinidi_did_resolver_cache_sdk::errors::{DIDCacheError, NetworkFetchError};
        let host = |status| {
            let mut error = NetworkFetchError::new("no answer");
            error.status = status;
            error.url = Some("https://answered HTTP 503/did.json".into());
            DIDCacheError::NetworkFetch(error)
        };
        let about = |why: &str| DIDCacheError::DIDError(format!("Resolution failed: {why}"));
        let witness = "WitnessProofError: Witnesses are configured but witness proofs could not \
                       be downloaded: ";
        for (error, unresolved) in [
            (DIDCacheError::NetworkTimeout, true),
            (DIDCacheError::TransportError("closed".into()), true),
            (DIDCacheError::ConfigError("none".into()), true),
            (host(None), true),
            (host(Some(503)), true),
            (host(Some(408)), true),
            (host(Some(429)), true),
            (host(Some(404)), false),
            (host(Some(403)), false),
            (about("not found"), false),
            (DIDCacheError::UnsupportedMethod("did:x".into()), false),
            (DIDCacheError::ParsingError("bad json".into()), false),
            (
                about(&format!(
                    "{witness}NetworkError: HTTP 404 (url: https://h/w.json)"
                )),
                true,
            ),
            (about(&format!("{witness}BlockedHost: 10.0.0.1")), false),
            (about("WitnessProofError: threshold of 2 not met"), false),
            // Text a DID or its host may choose, not at the start.
            (about(&format!("x {WITNESS_PROOFS_NOT_FETCHED}")), false),
            (about(TOOK_TOO_LONG), false),
            (
                DIDCacheError::OlderVersion {
                    did: "did:webvh:Qm:h.example".into(),
                    found: 3,
                    held: 4,
                },
                true,
            ),
            (DIDCacheError::Deactivated("deactivated".into()), false),
        ] {
            let prefixes = RESOLVER_ERROR.concat();
            let text = format!("{prefixes}{NOT_RESOLVED}{error}");
            assert_eq!(signer_unresolved(&text), unresolved, "{text}");
        }
        for (text, unresolved) in [
            (format!("{}{TOOK_TOO_LONG}", RESOLVER_ERROR.concat()), true),
            ("signature verification failed".into(), false),
            (
                format!("malformed proof: {NOT_RESOLVED}Network timeout"),
                false,
            ),
        ] {
            assert_eq!(signer_unresolved(&text), unresolved, "{text}");
        }
    }

    /// The whole way, with a resolver service nobody runs: the refusal is
    /// `unavailable`, which a client may retry, and the proof is not accepted.
    #[tokio::test]
    async fn a_signer_that_cannot_be_looked_up_now_is_answered_unavailable() {
        let (_, mut secret) = did_key();
        let did = "did:web:signer.example";
        secret.id = format!("{did}#key-1");
        let doc = signed(
            doc_json(ACCOUNT_UPDATE, did, Some(affinidi_time::now())),
            &secret,
        )
        .await;
        let client = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_network_mode("ws://127.0.0.1:9/did/v1/ws")
                .with_network_timeout(200)
                .build(),
        )
        .await
        .unwrap();
        let parsed: TrustTask<Value> = serde_json::from_value(doc.clone()).unwrap();
        let refused = check(
            &parsed,
            &doc,
            policy_of(&doc),
            did,
            affinidi_time::now(),
            &proof_verifier(signing_key_resolver(client)),
        )
        .await
        .expect_err("not accepted");
        assert!(
            matches!(refused, Rejection::SignerUnresolved(_)),
            "{refused:?}"
        );
        assert_eq!(refused.code(), "unavailable");
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// A refused Trust Task tells the client both DIDs, but logs only their
    /// hashes.
    #[test]
    fn identity_mismatch_refusal_logs_hashes_not_dids() {
        use affinidi_messaging_mediator_common::did_identity::did_hash;
        let rejection = Rejection::IdentityMismatch {
            issuer: "did:example:issuer".into(),
            sender: "did:example:alice".into(),
        };
        let session = crate::common::session::Session {
            session_id: "s".into(),
            ..Default::default()
        };
        let err = tt_problem_logged(
            &session,
            rejection.code(),
            rejection.detail(),
            rejection.log_detail(),
            rejection.status(),
        );
        let MediatorError::MediatorError(_, _, _, report, _, _) = &err else {
            panic!("a Trust Task refusal is a problem report: {err:?}");
        };
        assert!(
            report.comment.contains("did:example:alice"),
            "{}",
            report.comment
        );
        let log = err.log_text();
        assert!(!log.contains("did:example"), "{log}");
        assert!(log.contains(&did_hash("did:example:alice")), "{log}");
        assert!(log.contains(&did_hash("did:example:issuer")), "{log}");
    }
    use affinidi_did_common::DocumentExt;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use affinidi_secrets_resolver::secrets::Secret;
    use std::time::Duration;
    use trust_tasks_proof::affinidi::{
        ProofPurpose, ProofPurposeResolver, SignOptions, sign_trust_task,
    };

    const ACCOUNT_UPDATE: &str = "https://trusttasks.org/spec/messaging/account/update/0.1";
    const ACCOUNT_GET: &str = "https://trusttasks.org/spec/messaging/account/get/0.1";
    const MEDIATOR: &str = "did:web:mediator.example";

    /// An Ed25519 `did:key` and its secret, keyed by the DID's own
    /// verification method (listed under both authentication and
    /// assertionMethod in a did:key document).
    fn did_key() -> (String, Secret) {
        let seed = [9u8; 32];
        let mb = Secret::generate_ed25519(None, Some(&seed))
            .get_public_keymultibase()
            .unwrap();
        let did = format!("did:key:{mb}");
        let secret = Secret::generate_ed25519(Some(&format!("{did}#{mb}")), Some(&seed));
        (did, secret)
    }

    fn doc_json(type_uri: &str, issuer: &str, issued_at: Option<SystemTime>) -> Value {
        let mut doc = serde_json::json!({
            "id": "urn:uuid:5b1e0a1e-0000-4000-8000-000000000001",
            "type": type_uri,
            "issuer": issuer,
            "recipient": MEDIATOR,
            "payload": { "did": "abc", "accountType": "admin" },
        });
        if let Some(at) = issued_at {
            doc["issuedAt"] = Value::String(affinidi_time::format_rfc3339(at).unwrap());
        }
        doc
    }

    async fn signed(doc: Value, secret: &Secret) -> Value {
        sign_trust_task(&doc, secret, SignOptions::new())
            .await
            .unwrap()
    }

    fn policy_of(doc: &Value) -> SpecPolicy {
        use crate::task_specs::messaging::account;
        match doc["type"].as_str().unwrap() {
            ACCOUNT_UPDATE => SpecPolicy::of::<account::update::v0_1::Payload>(),
            ACCOUNT_GET => SpecPolicy::of::<account::get::v0_1::Payload>(),
            other => panic!("no test policy for {other}"),
        }
    }

    async fn run(doc: Value, sender: &str) -> Result<(), Rejection> {
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let parsed: TrustTask<Value> = serde_json::from_value(doc.clone()).unwrap();
        check(
            &parsed,
            &doc,
            policy_of(&doc),
            sender,
            affinidi_time::now(),
            &proof_verifier(signing_key_resolver(resolver)),
        )
        .await
    }

    fn account_update_policy() -> SpecPolicy {
        SpecPolicy::of::<crate::task_specs::messaging::account::update::v0_1::Payload>()
    }

    #[test]
    fn a_far_expires_at_is_held_to_the_expiry_horizon() {
        // A producer's `expiresAt` a year out must not make the mediator keep
        // the record a year: the document is acceptable only to the horizon.
        let (did, _) = did_key();
        let now = affinidi_time::now();
        let mut doc = doc_json(ACCOUNT_UPDATE, &did, Some(now));
        doc["expiresAt"] = Value::String(
            affinidi_time::format_rfc3339(now + Duration::from_secs(365 * 86_400)).unwrap(),
        );
        let doc: TrustTask<Value> = serde_json::from_value(doc).unwrap();
        let end = retention_end(&doc, account_update_policy(), now).unwrap();
        let horizon =
            doc.issued_at.as_ref().unwrap().system_time() + trust_tasks_rs::DEFAULT_EXPIRY_HORIZON;
        assert!(
            end >= horizon,
            "the record must outlast the horizon: {end:?}"
        );
        assert!(
            end <= horizon + Duration::from_secs(5 * 60),
            "retained until {end:?}"
        );
    }

    #[test]
    fn the_replay_record_lasts_as_long_as_a_stated_expiry_is_accepted() {
        // A day's `expiresAt` is accepted for the day, past the five-minute
        // maximum age, so the record must last the day: a record dropped at
        // five minutes would let a replay at an hour run twice.
        let (did, _) = did_key();
        let now = affinidi_time::now();
        let mut doc = doc_json(ACCOUNT_UPDATE, &did, Some(now));
        let tomorrow = now + Duration::from_secs(86_400);
        doc["expiresAt"] = Value::String(affinidi_time::format_rfc3339(tomorrow).unwrap());
        let doc: TrustTask<Value> = serde_json::from_value(doc).unwrap();
        let later = now + Duration::from_secs(3_600);
        assert!(
            doc.validate_freshness(later, &freshness_for(account_update_policy()))
                .is_ok(),
            "an hour on, the document is still acceptable"
        );
        let end = retention_end(&doc, account_update_policy(), now).unwrap();
        assert_eq!(
            affinidi_time::unix_seconds(end),
            affinidi_time::unix_seconds(tomorrow)
        );
    }

    #[test]
    fn a_near_expires_at_shortens_the_replay_record() {
        let (did, _) = did_key();
        let now = affinidi_time::now();
        let mut doc = doc_json(ACCOUNT_UPDATE, &did, Some(now));
        let soon = now + Duration::from_secs(30);
        doc["expiresAt"] = Value::String(affinidi_time::format_rfc3339(soon).unwrap());
        let doc: TrustTask<Value> = serde_json::from_value(doc).unwrap();
        let end = retention_end(&doc, account_update_policy(), now).unwrap();
        assert_eq!(
            affinidi_time::unix_seconds(end),
            affinidi_time::unix_seconds(soon)
        );
    }

    #[tokio::test]
    async fn a_signed_fresh_task_from_its_issuer_is_accepted() {
        let (did, secret) = did_key();
        let doc = signed(
            doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now())),
            &secret,
        )
        .await;
        let result = run(doc, &did).await;
        assert!(result.is_ok(), "{result:?}");
    }

    /// A request whose `proof` is a set (Trust Tasks §4.7.4) verifies when
    /// every member does.
    #[tokio::test]
    async fn a_proof_set_whose_members_all_verify_is_accepted() {
        let (did, secret) = did_key();
        let signers: [&dyn trust_tasks_proof::affinidi::AffinidiSigner; 2] = [&secret, &secret];
        let doc = trust_tasks_proof::affinidi::sign_trust_task_set(
            &doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now())),
            &signers,
            SignOptions::new(),
        )
        .await
        .unwrap();
        assert_eq!(doc["proof"].as_array().map(Vec::len), Some(2));
        let result = run(doc, &did).await;
        assert!(result.is_ok(), "{result:?}");
    }

    /// What the verifier quotes from a proof is logged on one line, its DIDs as
    /// pseudonyms, in `warn` mode too; the client is told it as it is.
    #[tokio::test]
    async fn a_quoted_proof_is_one_log_line_without_dids() {
        let (did, secret) = did_key();
        let mut doc = signed(
            doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now())),
            &secret,
        )
        .await;
        doc["proof"]["verificationMethod"] =
            Value::String("did:web:other.example\nsecond line\u{202e}#key-1".into());
        let refused = run(doc, &did).await.expect_err("not accepted");
        assert!(matches!(refused, Rejection::ProofInvalid(_)), "{refused:?}");
        let told = refused.detail();
        assert!(
            told.contains("did:web:other.example\nsecond line"),
            "{told}"
        );
        let log = refused.log_detail();
        assert!(log.contains("\\nsecond line\\u{202e}"), "{log}");
        assert!(!log.contains(['\n', '\u{202e}']), "{log}");
        for did in [did.as_str(), "did:web:other.example"] {
            assert!(!log.contains(did), "{log}");
            let shown = crate::log_events::did_log(did).to_string();
            assert!(log.contains(&shown), "{log}");
        }
    }

    /// All or nothing: one member that fails refuses the document, even when
    /// the other verifies.
    #[tokio::test]
    async fn a_proof_set_with_one_bad_member_is_proof_invalid() {
        let (did, secret) = did_key();
        let signers: [&dyn trust_tasks_proof::affinidi::AffinidiSigner; 2] = [&secret, &secret];
        let mut doc = trust_tasks_proof::affinidi::sign_trust_task_set(
            &doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now())),
            &signers,
            SignOptions::new(),
        )
        .await
        .unwrap();
        let good = doc["proof"][0]["proofValue"].as_str().unwrap().to_string();
        let bad = doc["proof"][1]["proofValue"]
            .as_str()
            .unwrap()
            .replacen('z', "z1", 1);
        assert_ne!(good, bad);
        doc["proof"][1]["proofValue"] = Value::String(bad);
        let result = run(doc, &did).await;
        assert!(
            matches!(result, Err(Rejection::ProofInvalid(_))),
            "{result:?}"
        );
    }

    /// An empty set is malformed, never an absent proof: it fails to parse,
    /// so the request is refused before any check runs.
    #[tokio::test]
    async fn an_empty_proof_set_does_not_parse() {
        let (did, secret) = did_key();
        let mut doc = signed(
            doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now())),
            &secret,
        )
        .await;
        doc["proof"] = Value::Array(vec![]);
        assert!(serde_json::from_value::<TrustTask<Value>>(doc).is_err());
    }

    #[test]
    fn ml_dsa_65_is_an_allowed_suite_only_in_a_post_quantum_build() {
        let suites = allowed_suites();
        assert!(suites.contains(&CryptoSuite::EddsaJcs2022));
        // The variant itself exists only when data-integrity's post-quantum
        // feature is on, which this crate's `post-quantum` turns on.
        #[cfg(feature = "post-quantum")]
        assert!(suites.contains(&CryptoSuite::MlDsa65Jcs2024));
        #[cfg(not(feature = "post-quantum"))]
        assert_eq!(
            suites,
            vec![CryptoSuite::EddsaJcs2022, CryptoSuite::EddsaRdfc2022]
        );
    }

    #[tokio::test]
    async fn a_proof_verifies_over_the_bytes_as_sent_not_as_reparsed() {
        // `issuedAt` in `+00:00` form re-serialises as `Z`. A verifier that
        // checks the re-serialised document would fail this genuine proof.
        let (did, secret) = did_key();
        let mut doc = doc_json(ACCOUNT_UPDATE, &did, None);
        doc["issuedAt"] = Value::String(
            affinidi_time::format_rfc3339_secs(affinidi_time::now())
                .unwrap()
                .replace('Z', ".000+00:00"),
        );
        let doc = signed(doc, &secret).await;
        let result = run(doc, &did).await;
        assert!(result.is_ok(), "{result:?}");
    }

    #[tokio::test]
    async fn an_unsigned_proof_required_task_is_proof_required() {
        let (did, _) = did_key();
        let doc = doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now()));
        assert!(matches!(
            run(doc, &did).await,
            Err(Rejection::ProofRequired)
        ));
    }

    #[tokio::test]
    async fn a_task_that_does_not_require_a_proof_passes_unsigned() {
        // account/get requires a recipient but no proof.
        let (did, _) = did_key();
        let doc = doc_json(ACCOUNT_GET, &did, None);
        assert!(run(doc, &did).await.is_ok());
    }

    #[tokio::test]
    async fn a_consequential_task_without_issued_at_is_stale() {
        let (did, secret) = did_key();
        let doc = signed(doc_json(ACCOUNT_UPDATE, &did, None), &secret).await;
        assert!(matches!(run(doc, &did).await, Err(Rejection::Stale(_))));
    }

    #[tokio::test]
    async fn an_old_consequential_task_is_stale() {
        let (did, secret) = did_key();
        let an_hour_ago = affinidi_time::now() - Duration::from_secs(3_600);
        let doc = signed(doc_json(ACCOUNT_UPDATE, &did, Some(an_hour_ago)), &secret).await;
        assert!(matches!(run(doc, &did).await, Err(Rejection::Stale(_))));
    }

    #[tokio::test]
    async fn an_issuer_that_is_not_the_sender_is_refused() {
        // A validly signed document relayed by someone else is still refused:
        // authority is the sender's, not whoever's proof is attached.
        let (did, secret) = did_key();
        let doc = signed(
            doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now())),
            &secret,
        )
        .await;
        assert!(matches!(
            run(doc, "did:web:someone-else.example").await,
            Err(Rejection::IdentityMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn a_tampered_payload_is_proof_invalid() {
        let (did, secret) = did_key();
        let mut doc = signed(
            doc_json(ACCOUNT_UPDATE, &did, Some(affinidi_time::now())),
            &secret,
        )
        .await;
        doc["payload"]["accountType"] = Value::String("rootAdmin".into());
        assert!(matches!(
            run(doc, &did).await,
            Err(Rejection::ProofInvalid(_))
        ));
    }

    /// A DID on a private host is refused before resolution, in local and
    /// in network mode alike: the resolver service is never asked for it.
    #[tokio::test]
    async fn private_did_hosts_are_refused_in_either_resolver_mode() {
        const VM: &str = "did:webvh:QmScid:localhost%3A3000#key-0";
        const REFUSED: &str = "names a host this resolver does not contact";

        let local = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let err = signing_key_resolver(local)
            .resolve_vm_for_purpose(VM, ProofPurpose::Authentication)
            .await
            .expect_err("local mode refuses a localhost DID");
        assert!(err.to_string().contains(REFUSED), "{err}");

        let remote = DIDCacheClient::new(
            DIDCacheConfigBuilder::default()
                .with_network_mode("ws://127.0.0.1:9/did/v1/ws")
                .with_network_timeout(200)
                .build(),
        )
        .await
        .unwrap();
        let err = signing_key_resolver(remote)
            .resolve_vm_for_purpose(VM, ProofPurpose::Authentication)
            .await
            .expect_err("network mode refuses it too");
        assert!(err.to_string().contains(REFUSED), "{err}");
    }

    #[tokio::test]
    async fn a_key_agreement_key_cannot_sign() {
        // The did:key document's X25519 key is listed only under keyAgreement.
        // Point the proof at it: the resolver must refuse before any signature
        // check, because that key is not a signing key of the issuer.
        let (did, secret) = did_key();
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let ka = resolver.resolve(&did).await.unwrap().doc;
        let ka_kid = ka.find_key_agreement(None)[0].to_string();
        let err = CachedDidResolver::new(Arc::new(resolver))
            .resolve_vm_for_purpose(&ka_kid, ProofPurpose::AssertionMethod)
            .await
            .expect_err("a keyAgreement key must not resolve as a signing key");
        assert!(
            err.to_string().contains("not listed under assertionMethod"),
            "{err}"
        );
        // …and the ordinary signing key still resolves.
        let _ = secret;
        let _ = did;
    }
}
