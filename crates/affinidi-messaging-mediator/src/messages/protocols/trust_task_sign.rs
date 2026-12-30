//! Signing the mediator's Trust Task responses.
//!
//! Every success response leaves with a Data Integrity proof (`eddsa-jcs-2022`)
//! made with the mediator DID's Ed25519 key, so a client can hold the answer as
//! evidence independent of the transport it came over. `messaging/message/get`
//! requires it outright — that response can carry another account's stored
//! envelope — and the `messaging/*` specs recommend it for the rest.
//!
//! A mediator whose DID has no Ed25519 signing key answers unsigned and says so
//! once in the log; a signing failure with a key in hand is an error, never a
//! silent downgrade to unsigned.
//!
//! When the mediator's DID declares a `hybrid` or `pq` posture (its effective
//! posture, `vta/dids/_shared/0.5` §21) and its secrets hold the operational
//! ML-DSA-65 key it lists under `authentication`, a response carries a **proof
//! set** (Trust Tasks §4.7.4): an `eddsa-jcs-2022` member and an
//! `mldsa65-jcs-2024` member, both `authentication`. A client that verifies the
//! published-algorithm rule then sees the post-quantum member it expects; a
//! classical mediator keeps the single Ed25519 proof.

use crate::error_codes;
use std::sync::{Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

use affinidi_did_common::DocumentExt;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_mediator_common::errors::MediatorError;
use affinidi_secrets_resolver::SecretsResolver;
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use serde_json::Value;
use trust_tasks_proof::affinidi::{
    AffinidiSigner, CachedDidResolver, SignOptions, Verifier, sign_trust_task, sign_trust_task_set,
};

use crate::SharedData;
use crate::mux::proof::StatementVerifier;

/// How long a signing key found by [`signing_secret`] is reused before the
/// mediator DID is resolved and its secrets walked again. Bounds how long a
/// change to the DID's keys takes to reach response signing.
const SIGNING_KEY_TTL: Duration = Duration::from_secs(300);

/// Per-mediator Trust Task key material, held in `SharedData` so the hot path
/// neither resolves the mediator's own DID and walks its secrets for every
/// response, nor builds a fresh proof verifier for every request (#198). Every
/// verifier here uses one key resolver, so they share its limit on resolving a
/// DID again.
#[derive(Default)]
pub(crate) struct TrustTaskKeys {
    /// The last signing keys found, and when. Only keys found are kept: a
    /// failed resolution is retried on the next response rather than leaving
    /// responses unsigned for the TTL.
    signing: Mutex<Option<(Instant, SigningKeys)>>,
    resolver: OnceLock<CachedDidResolver>,
    verifier: OnceLock<Verifier>,
    statements: OnceLock<StatementVerifier>,
}

impl TrustTaskKeys {
    /// The proof verifier, built on first use.
    pub(crate) fn verifier(&self, client: &DIDCacheClient) -> &Verifier {
        self.verifier
            .get_or_init(|| super::trust_task_verify::proof_verifier(self.resolver(client)))
    }

    /// The mux statement verifier, built on first use.
    pub(crate) fn statements(&self, client: &DIDCacheClient) -> &StatementVerifier {
        self.statements
            .get_or_init(|| StatementVerifier::with_resolver(self.resolver(client)))
    }

    /// The one resolver of signing keys. Its clones share its limit.
    fn resolver(&self, client: &DIDCacheClient) -> CachedDidResolver {
        self.resolver
            .get_or_init(|| super::trust_task_verify::signing_key_resolver(client.clone()))
            .clone()
    }

    fn cached_signing(&self) -> Option<SigningKeys> {
        let slot = self.signing.lock().unwrap_or_else(|e| e.into_inner());
        slot.as_ref()
            .filter(|(at, _)| at.elapsed() < SIGNING_KEY_TTL)
            .map(|(_, keys)| keys.clone())
    }

    fn remember_signing(&self, keys: &SigningKeys) {
        *self.signing.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), keys.clone()));
    }
}

/// The keys the mediator signs its responses with.
#[derive(Clone)]
pub(crate) struct SigningKeys {
    /// The Ed25519 key of a single proof: an `assertionMethod` key if the DID
    /// declares one, else an `authentication` key.
    pub(crate) ed25519: Secret,
    /// The two `authentication` keys of a proof set — Ed25519, then ML-DSA-65
    /// — present only when the DID's effective posture is `hybrid` or `pq`
    /// and the secrets hold both.
    pub(crate) set: Option<(Secret, Secret)>,
}

/// Sign a response document (a serialised `TrustTask<R>`) as the mediator.
///
/// `issuer` is set to the mediator DID when the request named no recipient
/// (so `respond_with` left it empty) — the proof binds to the issuer, and the
/// mediator is the one answering. `issuedAt` is stamped if absent.
pub(crate) async fn sign_response(
    mut response: Value,
    state: &SharedData,
) -> Result<Value, MediatorError> {
    let mediator_did = &state.config.mediator_did;
    if let Some(obj) = response.as_object_mut() {
        obj.entry("issuer")
            .or_insert_with(|| Value::String(mediator_did.clone()));
        obj.entry("issuedAt").or_insert_with(|| {
            Value::String(crate::common::time::rfc3339_secs(affinidi_time::now()))
        });
    }

    let Some(keys) = signing_keys(state).await else {
        static WARNED: Once = Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                mediator_did = %mediator_did,
                "the mediator DID has no Ed25519 authentication/assertionMethod key \
                 among its secrets; Trust Task responses are sent unsigned, and \
                 messaging/message/get (which requires a signed response) cannot be \
                 answered conformantly"
            );
        });
        return Ok(response);
    };

    let signed = match &keys.set {
        Some((ed25519, ml_dsa_65)) => {
            let signers: [&dyn AffinidiSigner; 2] = [ed25519, ml_dsa_65];
            sign_trust_task_set(&response, &signers, SignOptions::new()).await
        }
        None => sign_trust_task(&response, &keys.ed25519, SignOptions::new()).await,
    };
    signed.map_err(|e| {
        MediatorError::InternalError(
            error_codes::INTERNAL_ERROR,
            "NA".into(),
            format!("couldn't sign the Trust Task response: {e}"),
        )
    })
}

/// The mediator's Ed25519 secret to sign with: an `assertionMethod` key if its
/// DID declares one, else an `authentication` key.
pub(crate) async fn signing_secret(state: &SharedData) -> Option<Secret> {
    signing_keys(state).await.map(|keys| keys.ed25519)
}

/// The mediator's response-signing keys ([`SigningKeys`]), cached for
/// [`SIGNING_KEY_TTL`].
pub(crate) async fn signing_keys(state: &SharedData) -> Option<SigningKeys> {
    if let Some(keys) = state.trust_task_keys.cached_signing() {
        return Some(keys);
    }
    let keys = find_signing_keys(state).await?;
    state.trust_task_keys.remember_signing(&keys);
    Some(keys)
}

/// [`signing_keys`] without the cache: resolve the mediator DID and walk its
/// secrets.
async fn find_signing_keys(state: &SharedData) -> Option<SigningKeys> {
    let did = &state.config.mediator_did;
    let doc = match state.did_resolver.resolve(did).await {
        Ok(resolved) => resolved.doc,
        Err(e) => {
            tracing::warn!(did = %did, error = %e, "couldn't resolve the mediator DID to pick a response-signing key");
            return None;
        }
    };
    let secrets = &state.config.security.mediator_secrets;
    let assertion = doc.find_assertion_method(None);
    let authentication = doc.find_authentication(None);
    let mut ed25519 = None;
    for kid in assertion.iter().chain(authentication.iter()) {
        if let Some(secret) = secrets.get_secret(kid).await
            && secret.get_key_type() == KeyType::Ed25519
        {
            ed25519 = Some(secret);
            break;
        }
    }
    let ed25519 = ed25519?;

    let posture = affinidi_did_common::posture::crypto_posture(&doc).effective;
    let mut auth_ed25519 = None;
    #[allow(unused_mut)]
    let mut auth_ml_dsa_65: Option<Secret> = None;
    if sets_proofs(posture) {
        for kid in &authentication {
            let Some(secret) = secrets.get_secret(kid).await else {
                continue;
            };
            match secret.get_key_type() {
                KeyType::Ed25519 if auth_ed25519.is_none() => auth_ed25519 = Some(secret),
                #[cfg(feature = "post-quantum")]
                KeyType::MlDsa65 if auth_ml_dsa_65.is_none() => auth_ml_dsa_65 = Some(secret),
                _ => {}
            }
        }
    }
    Some(SigningKeys {
        ed25519,
        set: auth_ed25519.zip(auth_ml_dsa_65),
    })
}

/// Whether a mediator at `posture` signs its responses with a proof set.
/// Only a build that can make an ML-DSA proof does (`post-quantum`).
pub(crate) fn sets_proofs(posture: affinidi_did_common::posture::CryptoPosture) -> bool {
    use affinidi_did_common::posture::CryptoPosture;
    cfg!(feature = "post-quantum") && matches!(posture, CryptoPosture::Hybrid | CryptoPosture::Pq)
}

#[cfg(test)]
mod tests {
    use super::sets_proofs;
    use affinidi_did_common::posture::CryptoPosture;

    #[test]
    fn only_a_hybrid_or_pq_mediator_signs_with_a_proof_set() {
        assert!(!sets_proofs(CryptoPosture::Classical));
        assert_eq!(
            sets_proofs(CryptoPosture::Hybrid),
            cfg!(feature = "post-quantum")
        );
        assert_eq!(
            sets_proofs(CryptoPosture::Pq),
            cfg!(feature = "post-quantum")
        );
    }

    /// The set a hybrid mediator signs with verifies: an Ed25519 member and an
    /// ML-DSA-65 member, `eddsa-jcs-2022` and `mldsa65-jcs-2024`.
    #[cfg(feature = "post-quantum")]
    #[tokio::test]
    async fn a_hybrid_response_carries_an_ed25519_and_an_ml_dsa_65_member() {
        use affinidi_secrets_resolver::secrets::Secret;
        use trust_tasks_proof::affinidi::{AffinidiSigner, SignOptions, sign_trust_task_set};
        let did = "did:web:mediator.example";
        let ed25519 = Secret::generate_ed25519(Some(&format!("{did}#key-1")), Some(&[3u8; 32]));
        let ml_dsa_65 =
            Secret::generate_ml_dsa_65(Some(&format!("{did}#key-pq")), Some(&[4u8; 32]));
        let signers: [&dyn AffinidiSigner; 2] = [&ed25519, &ml_dsa_65];
        let doc = serde_json::json!({
            "id": "urn:uuid:5b1e0a1e-0000-4000-8000-000000000002",
            "type": "https://trusttasks.org/spec/messaging/account/get/0.3#response",
            "issuer": did,
            "payload": {},
        });
        let signed = sign_trust_task_set(&doc, &signers, SignOptions::new())
            .await
            .unwrap();
        let suites: Vec<&str> = signed["proof"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["cryptosuite"].as_str().unwrap())
            .collect();
        assert_eq!(suites, ["eddsa-jcs-2022", "mldsa65-jcs-2024"]);
        for member in signed["proof"].as_array().unwrap() {
            assert_eq!(member["proofPurpose"], "authentication");
        }
    }
}
