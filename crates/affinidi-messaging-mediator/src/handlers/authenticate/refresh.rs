use super::super::message_inbound::InboundMessage;
use super::AuthRefreshResponse;
use super::helpers::{_create_access_token, _create_refresh_token};
use crate::common::jwt_auth::{clock_aware_validation, jwt_exp_is_expired, token_use_accepted};
use crate::didcomm_compat::MetaEnvelope;
use crate::error_codes;
use crate::{
    SharedData,
    common::authz::{self, Capability},
    common::session::{Session, SessionClaims, SessionState, TokenUse},
};
use affinidi_messaging_mediator_common::errors::{AppError, MediatorError, SuccessResponse};
use affinidi_messaging_mediator_common::store::RefreshRotation;
use affinidi_messaging_sdk::messages::{
    known::MessageType,
    problem_report::{ProblemReportScope, ProblemReportSorter},
};
use axum::{Json, extract::State};
use http::StatusCode;
use sha256::digest;
use tracing::{Instrument, Level, info, span, warn};

/// POST /authenticate/refresh
/// Refresh existing JWT tokens.
/// Initiated by the client when they notice JWT is expiring
/// Provide their refresh token, and if still valid then we issue a new access token
pub async fn authentication_refresh(
    State(state): State<SharedData>,
    Json(body): Json<InboundMessage>,
) -> Result<(StatusCode, Json<SuccessResponse<AuthRefreshResponse>>), AppError> {
    let _span = span!(Level::DEBUG, "authentication_refresh",);

    async move {
        let s = serde_json::to_string(&body).map_err(|e| {
            MediatorError::problem_with_log(
                error_codes::PARSE_ERROR, "", None,
                ProblemReportSorter::Error, ProblemReportScope::Protocol,
                "message.serialize", "Failed to serialize request body: {1}",
                vec![e.to_string()], StatusCode::BAD_REQUEST,
                format!("Failed to serialize request body: {e}"),
            )
        })?;

        let envelope = match MetaEnvelope::new(&s, &state.did_resolver).await {
            Ok(envelope) => envelope,
            Err(e) => {
                return Err(MediatorError::problem_with_log(
                    error_codes::MESSAGE_ENVELOPE_READ,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.envelope.read",
                    "Couldn't read DIDComm envelope: {1}",
                    vec![e.to_string()],
                    StatusCode::BAD_REQUEST,
                    format!("Couldn't read DIDComm envelope: {e}"),
                )
                .into());
            }
        };

        // Unpack the message + enforce the signed/encrypted invariant.
        let (msg, _unpack_metadata) =
            super::helpers::unpack_auth_message(&envelope, &state).await?;

        // The authcrypt sender is the identity this request proves. The inner
        // plaintext must name the same DID, as on `/authenticate`.
        let Some(from_did) = envelope.from_did.clone() else {
            return Err(MediatorError::problem(
                error_codes::AUTH_FROM_MISSING,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authentication.message.from.missing",
                "DIDComm message is missing the from: header. Required for this transaction",
                vec![],
                StatusCode::BAD_REQUEST,
            )
            .into());
        };
        match &msg.from {
            Some(msg_from) if *msg_from == from_did => (),
            Some(_) => {
                return Err(MediatorError::problem(
                    error_codes::MESSAGE_FROM_INCORRECT,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.from.incorrect",
                    "Inner DIDComm plaintext from field does NOT match signing or encryption DID",
                    vec![],
                    StatusCode::BAD_REQUEST,
                )
                .into());
            }
            None => {
                return Err(MediatorError::problem(
                    error_codes::AUTH_FROM_MISSING,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "authentication.message.from.missing",
                    "DIDComm message is missing the from: header. Required for this transaction",
                    vec![],
                    StatusCode::BAD_REQUEST,
                )
                .into());
            }
        }

        // Only accepts AffinidiAuthenticateRefresh messages
        match msg.typ.as_str().parse::<MessageType>().map_err(|err| {
            MediatorError::problem_with_log(
                error_codes::MESSAGE_TYPE_INCORRECT,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "message.type.incorrect",
                "Unexpected message type: {1}. Reason: {2}",
                vec![crate::log_events::sender_text(&msg.typ), crate::log_events::sender_text(&err)],
                StatusCode::BAD_REQUEST,
                format!("Unexpected message type: {}. Reason: {}", crate::log_events::sender_text(&msg.typ), crate::log_events::sender_text(&err)),
            )
        })? {
            MessageType::AffinidiAuthenticateRefresh => (),
            _ => {
                return Err(MediatorError::problem_with_log(
                    error_codes::MESSAGE_TYPE_INCORRECT,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.type.incorrect",
                    "Unexpected message type: {1}",
                    vec![crate::log_events::sender_text(&msg.typ)],
                    StatusCode::BAD_REQUEST,
                    format!("Unexpected message type: {}", crate::log_events::sender_text(&msg.typ)),
                )
                .into());
            }
        }

        // Ensure the message hasn't expired
        let now = state.clock.unix_secs();
        if let Some(expires) = msg.expires_time {
            if expires <= now {
                return Err(MediatorError::problem_with_log(
                    error_codes::MESSAGE_EXPIRED,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "message.expired",
                    "Message has expired: {1}",
                    vec![expires.to_string()],
                    StatusCode::BAD_REQUEST,
                    "Message has expired",
                )
                .into());
            }
        } else {
            // Authentication responses must have an expires_time header
            return Err(MediatorError::problem(
                error_codes::EXPIRES_TIME_MISSING,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "message.expires_time.missing",
                "Authentication messages must include an expires_time header",
                vec![],
                StatusCode::BAD_REQUEST,
            )
            .into());
        }

        let refresh_token = if let Some(refresh_token) = msg.body.get("refresh_token") {
            if let Some(refresh_token) = refresh_token.as_str() {
                refresh_token
            } else {
                return Err(MediatorError::problem_with_log(
                    error_codes::REFRESH_TOKEN_PARSE,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "authentication.session.refresh_token.parse",
                    "Failed to parse JWT refresh token: not a string",
                    vec![],
                    StatusCode::BAD_REQUEST,
                    "Failed to parse JWT refresh token: not a string",
                )
                .into());
            }
        } else {
            return Err(MediatorError::problem_with_log(
                error_codes::REFRESH_TOKEN_PARSE,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authentication.session.refresh_token.parse",
                "Failed to parse JWT refresh token: missing",
                vec![],
                StatusCode::BAD_REQUEST,
                "Failed to parse JWT refresh token: missing",
            )
            .into());
        };

        // Decode the refresh token. Expiry is checked against the injected
        // clock below (not by jsonwebtoken) — see `clock_aware_validation`.
        let results = match jsonwebtoken::decode::<SessionClaims>(
            refresh_token,
            state.config.security.jwt_decoding_key(),
            &clock_aware_validation(),
        ) {
            Ok(token) => token,
            Err(err) => {
                return Err(MediatorError::problem_with_log(
                    error_codes::REFRESH_TOKEN_PARSE,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "authentication.session.refresh_token.parse",
                    "Failed to decode JWT refresh token. Reason: {1}",
                    vec![err.to_string()],
                    StatusCode::BAD_REQUEST,
                    format!("Failed to decode JWT refresh token. Reason: {err}"),
                )
                .into());
            }
        };

        // Reject an expired refresh token. jsonwebtoken no longer does this
        // (its `exp` check is disabled so the injected clock governs expiry),
        // so we must — same leeway/boundary as before.
        if jwt_exp_is_expired(results.claims.exp, now) {
            return Err(MediatorError::problem_with_log(
                error_codes::REFRESH_TOKEN_EXPIRED,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authentication.session.refresh_token.expired",
                "Refresh token has expired",
                vec![],
                StatusCode::BAD_REQUEST,
                "Refresh token has expired",
            )
            .into());
        }

        // Only a refresh token is exchanged here. Refused before the stored
        // hash is consulted, so presenting an access token does not end the
        // session the way a reused refresh token does.
        if !token_use_accepted(
            &results.claims,
            TokenUse::Refresh,
            now,
            state.config.security.jwt_access_expiry,
        ) {
            return Err(MediatorError::problem_with_log(
                error_codes::REFRESH_TOKEN_PARSE,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authentication.session.refresh_token.parse",
                "Token is not a refresh token",
                vec![],
                StatusCode::BAD_REQUEST,
                "Token presented for refresh is not a refresh token",
            )
            .into());
        }

        // A refresh token can only be exchanged by the DID it was issued to.
        if !affinidi_messaging_mediator_common::did_identity::same_account(
            &from_did,
            &results.claims.sub,
        ) {
            return Err(session_mismatch(&from_did, &results.claims.sub));
        }

        // Refresh token is valid - check against database and ensure it still exists.
        // The session is joined with its owner's account, so the ACLs checked
        // below are the owner's. Convert from the trait-layer Session to the
        // local Session shape so the rest of this handler keeps comparing
        // against `SessionState` enum variants imported from
        // `crate::common::session`.
        let session_check: Session = state
            .database
            .get_session(&results.claims.session_id, &results.claims.sub)
            .await
            .map_err(|e| {
                if e.is_storage_cap() {
                    return e;
                }
                // The session ended with its account: tell the client to
                // authenticate again rather than to retry.
                if let MediatorError::Unauthorized(..) = e {
                    return MediatorError::problem_with_log(
                        error_codes::AUTH_SESSION_INVALID,
                        "",
                        None,
                        ProblemReportSorter::Error,
                        ProblemReportScope::Protocol,
                        "authentication.session.invalid",
                        "Session is no longer valid; authenticate again",
                        vec![],
                        StatusCode::UNAUTHORIZED,
                        format!("Refresh refused: {e}"),
                    );
                }
                MediatorError::problem_with_log(
                    error_codes::DB_OPERATION_ERROR,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "me.res.storage.error",
                    "Database transaction error: {1}",
                    vec![e.to_string()],
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Database transaction error: {e}"),
                )
            })?
            .into();

        // The session the token names must belong to the token's subject
        // (and so to the sender).
        if !affinidi_messaging_mediator_common::did_identity::same_account(
            &session_check.did,
            &results.claims.sub,
        ) {
            return Err(session_mismatch(&from_did, &session_check.did));
        }

        // Is the session in an authenticated state? If not, then we can't refresh
        if session_check.state != SessionState::Authenticated {
            return Err(MediatorError::problem_with_log(
                error_codes::AUTH_SESSION_INVALID,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authentication.session.invalid",
                "Session is in an invalid state to complete authentication. Should be Authenticated, instead is {1}",
                vec![session_check.state.to_string()],
                StatusCode::BAD_REQUEST,
                format!("Session is in an invalid state to complete authentication. Should be Authenticated, instead is {}", session_check.state),
            )
            .into());
        }

        // Does the Global ACL still allow them to connect?
        if authz::require_capability(&session_check.acls, Capability::NotBlocked).is_err() {
            info!(did = %crate::log_events::did_log(&session_check.did), "DID is blocked from connecting");
            return Err(MediatorError::problem(
                error_codes::AUTH_DID_BLOCKED,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authentication.blocked",
                "DID is blocked",
                vec![],
                StatusCode::FORBIDDEN,
            )
            .into());
        }

        // Generate a new access token
        let (access_token, access_expires_at) = _create_access_token(
            &session_check.did,
            &session_check.session_id,
            state.config.security.jwt_access_expiry,
            now,
            state.config.security.jwt_encoding_key(),
        )?;

        // Generate a new refresh token (rotation — old one is now invalid)
        let refresh_expiry = state.config.security.refresh_token_lifetime();
        let (new_refresh_token, new_refresh_expires_at, new_refresh_hash) = _create_refresh_token(
            &session_check.did,
            &session_check.session_id,
            refresh_expiry,
            now,
            state.config.security.jwt_encoding_key(),
        )?;

        // One-time use: the store swaps the presented token's hash for the
        // new one only if it is the current hash, in one atomic step, so two
        // requests with the same token cannot both succeed.
        let rotation = state
            .database
            .rotate_refresh_token_hash(
                &session_check.session_id,
                &digest(refresh_token),
                &new_refresh_hash,
            )
            .await
            .map_err(|e| {
                if e.is_storage_cap() {
                    return e;
                }
                MediatorError::problem_with_log(
                    error_codes::DB_OPERATION_ERROR,
                    "",
                    None,
                    ProblemReportSorter::Error,
                    ProblemReportScope::Protocol,
                    "me.res.storage.error",
                    "Database transaction error: {1}",
                    vec![e.to_string()],
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("Database transaction error: {e}"),
                )
            })?;

        let reason = match rotation {
            RefreshRotation::Rotated => None,
            // Already exchanged: whoever holds the current token and whoever
            // presented this one cannot be told apart, so the session ends
            // and the DID must authenticate again.
            RefreshRotation::Mismatch => Some("refresh_token_reuse"),
            // A session with no recorded refresh token cannot be checked.
            RefreshRotation::Missing => Some("refresh_token_missing"),
        };
        if let Some(reason) = reason {
            metrics::counter!(crate::common::metrics::names::AUTH_FAILURES_TOTAL, "reason" => reason).increment(1);
            if let Err(e) = state.database.delete_session(&session_check.session_id).await {
                warn!(
                    session_id = %session_check.session_id,
                    "Couldn't end the session after a refused refresh: {e}"
                );
            }
            info!(
                "{}: refresh refused ({reason}); session ended for DID({})",
                session_check.session_id,
                crate::log_events::did_log(&session_check.did)
            );
            return Err(MediatorError::problem_with_log(
                error_codes::REFRESH_TOKEN_REUSE,
                "",
                None,
                ProblemReportSorter::Error,
                ProblemReportScope::Protocol,
                "authentication.session.refresh_token.reuse",
                "Refresh token is no longer valid for this session; authenticate again",
                vec![],
                StatusCode::UNAUTHORIZED,
                format!("Refresh token refused ({reason}); session ended"),
            )
            .into());
        }

        metrics::counter!(crate::common::metrics::names::AUTH_REFRESH_TOTAL).increment(1);
        info!(
            "{}: JWT tokens refreshed for DID({})",
            session_check.session_id,
            crate::log_events::did_log(&session_check.did)
        );

        Ok((
            StatusCode::OK,
            Json(SuccessResponse {
                session_id: session_check.session_id.clone(),
                http_code: StatusCode::OK.as_u16(),
                error_code: 0,
                error_code_str: "NA".to_string(),
                message: "Success".to_string(),
                data: Some(AuthRefreshResponse {
                    access_token,
                    access_expires_at,
                    refresh_token: new_refresh_token,
                    refresh_expires_at: new_refresh_expires_at,
                }),
            }),
        ))
    }
    .instrument(_span)
    .await
}

/// The refresh token, its session and the sender do not name one DID.
fn session_mismatch(sender: &str, other: &str) -> AppError {
    MediatorError::problem_with_log(
        error_codes::AUTH_SESSION_MISMATCH,
        "",
        None,
        ProblemReportSorter::Error,
        ProblemReportScope::Protocol,
        "authentication.session.mismatch",
        "DID mismatch during authentication process",
        vec![],
        StatusCode::BAD_REQUEST,
        format!(
            "DID mismatch on token refresh: sender_hash({}) session_hash({})",
            affinidi_messaging_mediator_common::did_identity::did_hash(sender),
            affinidi_messaging_mediator_common::did_identity::did_hash(other)
        ),
    )
    .into()
}
