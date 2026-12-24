use super::{AuthenticationChallenge, ChallengeBody};
use crate::error_codes;
use crate::{
    SharedData,
    common::session::{Session, SessionState},
};
use affinidi_messaging_mediator_common::errors::{AppError, MediatorError, SuccessResponse};
use affinidi_messaging_mediator_common::store::{StatCounter, TrustTaskClaim};
use affinidi_messaging_sdk::{
    messages::problem_report::{ProblemReportScope, ProblemReportSorter},
    protocols::mediator::{accounts::AccountType, acls::MediatorACLSet},
};
use axum::{Json, extract::State};
use http::StatusCode;
use rand::RngExt;
use ring::hmac;
use std::time::Duration;
use tracing::{Instrument, Level, debug, span};

/// How long a challenge may be answered, in seconds.
pub(crate) const CHALLENGE_TTL_SECS: u64 = 180;

/// Random bytes in a challenge's nonce: VTI-SES-001's 128 bits.
const NONCE_LEN: usize = 16;

/// Hex digits in a challenge `session_id`: the nonce, then the expiry (unix
/// seconds, 16 hex digits).
const SESSION_ID_HEX_LEN: usize = 2 * NONCE_LEN + 16;

/// POST /authenticate/challenge
///
/// Step one of authentication. Every syntactically valid request gets a
/// challenge of the same form, by the same computation, whatever the DID —
/// enrolled, unknown or blocked — and nothing is read or written for it
/// (VTI-SES-007). Whether the DID may log in is decided once it has answered
/// with a signature that verifies (`helpers::register_account_after_proof`),
/// so the refusal is never visible to a caller that does not hold its key.
///
/// The challenge is stateless (VTI-SES-005 with a per-subject limit of zero):
/// `session_id` carries a nonce and the expiry, and the challenge is a MAC over
/// the DID's account hash and `session_id`, so it is bound to its subject
/// (VTI-SES-002) and expires (VTI-SES-003). A record is written only when an
/// answer verifies, and kept until the expiry, so a challenge is redeemed at
/// most once (VTI-SES-004; see `redeem`). Issuance stays charged to the per-IP
/// limit on unauthenticated callers (VTI-TRN-029).
pub async fn authentication_challenge(
    State(state): State<SharedData>,
    Json(body): Json<ChallengeBody>,
) -> Result<(StatusCode, Json<SuccessResponse<AuthenticationChallenge>>), AppError> {
    // Reject empty / non-DID-shaped requests up-front: the DID is what the
    // challenge is bound to, and it must survive into the session it opens.
    if !is_acceptable_challenge_did(&body.did) {
        return Err(MediatorError::problem(
            error_codes::AUTH_INVALID_DID,
            "",
            None,
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "authentication.challenge.invalid_did",
            "Challenge body must include a `did:`-shaped DID",
            vec![],
            StatusCode::BAD_REQUEST,
        )
        .into());
    }

    let did_hash = affinidi_messaging_mediator_common::did_identity::did_hash(&body.did);
    let (session_id, challenge) = issue(
        state.config.security.challenge_key(),
        &did_hash,
        state.clock.unix_secs(),
    );
    let _span = span!(
        Level::DEBUG,
        "authentication_challenge",
        session_id = session_id,
        did = %affinidi_messaging_mediator_common::log_pseudonym::of_hash(&did_hash)
    );
    async move {
        // Counted for every DID alike, so it says nothing about any one.
        if let Err(e) = state
            .database
            .stats_increment(StatCounter::SessionsCreated, 1)
            .await
        {
            debug!("couldn't count the challenge: {e}");
        }
        metrics::counter!(crate::common::metrics::names::AUTH_CHALLENGES_TOTAL).increment(1);
        debug!(did = %crate::log_events::hash_log(&did_hash), "Challenge sent");

        Ok((
            StatusCode::OK,
            Json(SuccessResponse {
                session_id: session_id.clone(),
                http_code: StatusCode::OK.as_u16(),
                error_code: 0,
                error_code_str: "NA".to_string(),
                message: "Success".to_string(),
                data: Some(AuthenticationChallenge {
                    challenge,
                    session_id,
                }),
            }),
        ))
    }
    .instrument(_span)
    .await
}

/// A new challenge for the account `did_hash`: `(session_id, challenge)`.
fn issue(key: &hmac::Key, did_hash: &str, now: u64) -> (String, String) {
    let nonce: [u8; NONCE_LEN] = rand::rng().random();
    let expires = now.saturating_add(CHALLENGE_TTL_SECS);
    let session_id = format!("{}{expires:016x}", to_hex(&nonce));
    let challenge = challenge_for(key, did_hash, &session_id);
    (session_id, challenge)
}

/// The challenge `session_id` carries for the account `did_hash`.
fn challenge_for(key: &hmac::Key, did_hash: &str, session_id: &str) -> String {
    let tag = hmac::sign(key, format!("{did_hash}\n{session_id}").as_bytes());
    to_hex(tag.as_ref())
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// When `session_id` expires, if it is one [`issue`] makes.
fn expiry_of(session_id: &str) -> Option<u64> {
    if session_id.len() != SESSION_ID_HEX_LEN
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u64::from_str_radix(&session_id[2 * NONCE_LEN..], 16).ok()
}

/// The challenge session an answer names: `session_id`, issued to `did`.
///
/// Fails, as a session that does not exist, when `session_id` is not one this
/// mediator issued, or has expired. A `session_id` issued to another DID is
/// not refused here: its challenge is computed for `did`, so the answer does
/// not carry it and the caller's constant-time comparison (or signature check)
/// refuses it (VTI-SES-010).
pub(super) fn challenge_session(
    state: &SharedData,
    session_id: &str,
    did: &str,
) -> Result<Session, MediatorError> {
    let now = state.clock.unix_secs();
    let not_found = || affinidi_messaging_mediator_common::store::session_not_found(session_id);
    let expires = expiry_of(session_id).ok_or_else(not_found)?;
    // Past its expiry, or further ahead than one is ever issued.
    if expires <= now || expires > now.saturating_add(CHALLENGE_TTL_SECS) {
        return Err(not_found());
    }
    let did_hash = affinidi_messaging_mediator_common::did_identity::did_hash(did);
    Ok(Session {
        session_id: session_id.to_string(),
        challenge: challenge_for(state.config.security.challenge_key(), &did_hash, session_id),
        state: SessionState::ChallengeSent,
        did: did.to_string(),
        did_hash,
        authenticated: false,
        acls: MediatorACLSet::default(),
        account_type: AccountType::Standard,
        expires_at: 0,
        refresh_token_hash: None,
    })
}

/// Record that `session`'s challenge has been answered by a response that
/// verifies, and open the challenge session the login promotes.
///
/// The claim is one atomic store step keyed on `session_id`, kept until the
/// challenge expires: a second answer to the same challenge — a replay, or a
/// race — finds it and is refused (VTI-SES-004). Call it only once the answer
/// has been verified, so an unverified one leaves nothing behind.
pub(super) async fn redeem(state: &SharedData, session: &Session) -> Result<(), MediatorError> {
    let now = state.clock.unix_secs();
    let expires = expiry_of(&session.session_id)
        .filter(|&e| e > now)
        .ok_or_else(|| {
            affinidi_messaging_mediator_common::store::session_not_found(&session.session_id)
        })?;
    // The trust-task claim record is the store's one atomic claim-once
    // primitive; the key's prefix keeps challenges apart from tasks.
    let key = sha256::digest(format!("authentication-challenge\n{}", session.session_id));
    let verdict = state
        .database
        .trust_task_claim(&key, &session.did_hash, expires, now)
        .await
        .map_err(MediatorError::opaque_storage)?;
    if verdict != TrustTaskClaim::Fresh {
        return Err(MediatorError::problem(
            error_codes::AUTH_SESSION_INVALID,
            "",
            None,
            ProblemReportSorter::Error,
            ProblemReportScope::Protocol,
            "authentication.session.invalid",
            "Session is in an invalid state to complete authentication",
            vec![],
            StatusCode::BAD_REQUEST,
        ));
    }
    state
        .database
        .put_session(
            &session.to_store_session(),
            Duration::from_secs(expires - now),
        )
        .await
        .map_err(MediatorError::opaque_storage)
}

/// The longest DID `/authenticate/challenge` accepts, in bytes: the Trust
/// Tasks framework's own bound. A `did:peer:2` holding ML-DSA-65 and
/// ML-KEM-1024 keys beside its classical ones and a DIDComm service, as `pnm`
/// uses for its post-quantum identity, is about 5,100, and about 6,800 with
/// an `MLKEM768-X25519` key for TSP. The DID resolver then bounds what it
/// decodes (`MAX_COUNTED_DID_BYTES`).
pub(crate) const MAX_CHALLENGE_DID_LEN: usize = 8192;

/// `did:<method>:<method-specific-id>` with a lowercase-alphanumeric method,
/// a non-empty id, no more than [`MAX_CHALLENGE_DID_LEN`] bytes, and only
/// characters a DID URL may carry (RFC 3986 unreserved, sub-delims,
/// `:@/?#` and `%`-escapes). Not a full DID parser: it keeps whitespace,
/// control characters and oversized input out of the session store.
pub(crate) fn is_acceptable_challenge_did(did: &str) -> bool {
    if did.len() > MAX_CHALLENGE_DID_LEN {
        return false;
    }
    let Some(rest) = did.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && !id.is_empty()
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.'
                        | b'_'
                        | b'~'
                        | b'%'
                        | b'!'
                        | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                        | b'@'
                        | b'/'
                        | b'?'
                        | b'#'
                )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &[seed; 32])
    }

    /// Every challenge has one form: a 48-hex-digit session id carrying a
    /// 128-bit nonce and the expiry, and a 64-hex-digit challenge.
    #[test]
    fn a_challenge_has_one_form_and_expires() {
        let (sid, challenge) = issue(&key(1), "hash-a", 1_000);
        assert_eq!(sid.len(), SESSION_ID_HEX_LEN);
        assert_eq!(challenge.len(), 64);
        assert!(
            sid.bytes()
                .chain(challenge.bytes())
                .all(|b| b.is_ascii_hexdigit())
        );
        assert_eq!(expiry_of(&sid), Some(1_000 + CHALLENGE_TTL_SECS));
        // Fresh randomness each time.
        assert_ne!(issue(&key(1), "hash-a", 1_000).0, sid);
    }

    /// VTI-SES-002: the challenge is bound to its account, the session id and
    /// the mediator's key.
    #[test]
    fn a_challenge_is_bound_to_its_subject_and_key() {
        let (sid, challenge) = issue(&key(1), "hash-a", 1_000);
        assert_eq!(challenge_for(&key(1), "hash-a", &sid), challenge);
        assert_ne!(challenge_for(&key(1), "hash-b", &sid), challenge);
        assert_ne!(challenge_for(&key(2), "hash-a", &sid), challenge);
        let mut other = sid.clone();
        other.replace_range(0..1, if sid.starts_with('0') { "1" } else { "0" });
        assert_ne!(challenge_for(&key(1), "hash-a", &other), challenge);
    }

    #[test]
    fn only_issued_session_ids_carry_an_expiry() {
        for sid in [
            "",
            "Ab3dEf6hIj9k",
            &"g".repeat(SESSION_ID_HEX_LEN),
            &"A".repeat(SESSION_ID_HEX_LEN),
            &"0".repeat(SESSION_ID_HEX_LEN + 1),
        ] {
            assert_eq!(expiry_of(sid), None, "{sid}");
        }
    }

    #[test]
    fn accepts_dids_clients_send() {
        for did in [
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "did:peer:2.Vz6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc.SeyJ0IjoiZG0iLCJzIjp7InVyaSI6Imh0dHBzOi8vZXhhbXBsZS5jb20iLCJhIjpbImRpZGNvbW0vdjIiXX19",
            "did:web:mediator.example.com%3A8443:path",
            "did:webvh:QmScid:example.com:alice",
            "did:scid:vh:1:QmScid?versionId=2",
        ] {
            assert!(is_acceptable_challenge_did(did), "{did} should be accepted");
        }
    }

    /// ML-DSA-65 and ML-KEM-1024 public keys are 1,952 and 1,568 bytes, 2,670
    /// and 2,146 characters in base58btc.
    #[test]
    fn accepts_a_post_quantum_did_peer() {
        let did = format!(
            "did:peer:2.Vz6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V.\
             Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc.Vz{}.Ez{}.S{}",
            "8".repeat(2_670),
            "J".repeat(2_146),
            "e".repeat(250),
        );
        assert!(did.len() > 5_000, "{}", did.len());
        assert!(is_acceptable_challenge_did(&did));
    }

    #[test]
    fn refuses_malformed_dids() {
        for did in [
            "",
            "did:",
            "did:key",
            "did::abc",
            "did:KEY:abc",
            "did:key:",
            "notadid:key:abc",
            "did:key:abc def",
            "did:key:abc\n",
            "did:key:abc\"",
            "did:key:<script>",
            "did:key:caf\u{e9}",
        ] {
            assert!(
                !is_acceptable_challenge_did(did),
                "{did:?} should be refused"
            );
        }
    }

    #[test]
    fn refuses_dids_over_the_length_cap() {
        let prefix = "did:key:";
        let at_cap = format!(
            "{prefix}{}",
            "a".repeat(MAX_CHALLENGE_DID_LEN - prefix.len())
        );
        assert!(is_acceptable_challenge_did(&at_cap));
        let over = format!("{at_cap}a");
        assert!(!is_acceptable_challenge_did(&over));
    }
}
