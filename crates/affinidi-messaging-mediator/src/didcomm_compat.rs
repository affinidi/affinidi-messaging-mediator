//! The mediator's adapter over the `affinidi-messaging-didcomm` crate.
//!
//! Provides `MetaEnvelope` (routing headers read without decrypting),
//! `unpack`, and `pack_encrypted`, shaped the way the mediator's inbound and
//! outbound paths use them.
//!
//! ## Cost
//!
//! - `MetaEnvelope::new()` reads the envelope's routing headers with a typed
//!   probe that skips the bulky members (`ciphertext`, `payload`,
//!   `signatures`) without allocating them, and keeps only what `unpack()`
//!   needs (the envelope kind and the recipient key ids), not a parsed copy
//!   of the whole message.
//! - The decryption itself parses the JWE again: `decrypt_bound` in
//!   `affinidi-messaging-didcomm` takes the JWE as a string. Handing it the
//!   already-parsed envelope needs an API there (a follow-up in
//!   affinidi-tdk-rs); until then a JWE is parsed twice, not once.
//! - Sender public key resolution is done lazily during decryption, not eagerly.

use affinidi_crypto::jose::key_agreement::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
use affinidi_did_common::{
    document::DocumentExt,
    key_negotiation::{DEFAULT_CURVE_PREFERENCE, negotiate_authcrypt, select_anoncrypt_key},
    verification_method::{VerificationMethod, VerificationRelationship},
};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
#[cfg(feature = "post-quantum")]
use affinidi_messaging_didcomm::jws::verify::{MlDsaParameterSet, verify_ml_dsa_bound};
use affinidi_messaging_didcomm::{
    jwe::{
        decrypt::{DecryptedJwe, SenderKey, decrypt_bound},
        envelope::ProtectedHeader,
    },
    jws::verify::{SignerKey, VerifiedJws, VerifyKey, verify_bound},
    message::{
        Message,
        pack::{pack_encrypted_anoncrypt, pack_encrypted_authcrypt},
    },
};
use affinidi_messaging_sdk::messages::compat::{PackEncryptedMetadata, UnpackMetadata};
use affinidi_messaging_sdk::messages::wrapping::{CryptoLayer, EncLayerKind, MessageWrappingType};
use affinidi_secrets_resolver::SecretsResolver;
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use tracing::warn;

/// Envelope metadata extracted without decryption.
pub struct MetaEnvelope {
    /// The raw message string
    pub raw: String,
    /// SHA-256 hash of the raw message
    pub sha256_hash: String,
    /// The `to` DID extracted from the JWE recipients (kid)
    pub to_did: Option<String>,
    /// The `from` DID extracted from the JWE protected header (skid)
    pub from_did: Option<String>,
    /// Metadata about the envelope
    pub metadata: EnvelopeMetadata,
    /// Which of the three DIDComm envelope forms this is.
    kind: EnvelopeKind,
    /// A JWE's recipient key ids, in envelope order (empty otherwise).
    recipient_kids: Vec<String>,
    /// The sender's specific key id (full `skid`) for ECDH-1PU key resolution
    sender_kid: Option<String>,
}

/// The three DIDComm envelope forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvelopeKind {
    Jwe,
    Jws,
    Plaintext,
}

/// The members of an envelope `MetaEnvelope::new` reads. Only presence is
/// needed of the bulky ones, so they are skipped (`IgnoredAny`) rather than
/// copied into a JSON tree: a 1 MiB ciphertext is not allocated a second
/// time just to learn that it is there.
#[derive(serde::Deserialize)]
struct EnvelopeProbe {
    ciphertext: Option<serde::de::IgnoredAny>,
    recipients: Option<serde_json::Value>,
    protected: Option<serde_json::Value>,
    payload: Option<serde::de::IgnoredAny>,
    signatures: Option<serde::de::IgnoredAny>,
    #[serde(rename = "type")]
    typ: Option<serde::de::IgnoredAny>,
    to: Option<serde_json::Value>,
    from: Option<serde_json::Value>,
}

/// Metadata about the envelope format
#[derive(Debug, Default)]
pub struct EnvelopeMetadata {
    pub encrypted: bool,
    pub authenticated: bool,
}

impl MetaEnvelope {
    /// Parse a raw message string to extract envelope metadata.
    ///
    /// Reads the routing headers only (see the module's notes on cost).
    /// The resolver is not used; the parameter is kept for API compatibility.
    pub async fn new(message: &str, _did_resolver: &DIDCacheClient) -> Result<Self, String> {
        let sha256_hash = sha256::digest(message);

        let value: EnvelopeProbe = serde_json::from_str(message)
            .map_err(|e| format!("Cannot parse message as JSON: {e}"))?;

        if value.ciphertext.is_some() && value.recipients.is_some() {
            // JWE envelope
            let mut to_did = None;
            let mut from_did = None;
            let mut sender_kid: Option<String> = None;
            let mut authenticated = false;

            // Every recipient key id, in order: `unpack` looks for a local
            // secret among them. The first names the `to` DID.
            let recipient_kids: Vec<String> = value
                .recipients
                .as_ref()
                .and_then(|r| r.as_array())
                .map(|recipients| {
                    recipients
                        .iter()
                        .filter_map(|r| r["header"]["kid"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if let Some(kid) = recipient_kids.first() {
                to_did = Some(match kid.find('#') {
                    Some(hash_pos) => kid[..hash_pos].to_string(),
                    None => kid.clone(),
                });
            }

            // An authcrypt envelope names its sender by `skid`, which must be
            // bound to the `apu` the key derivation uses; one naming two
            // senders, or none, is refused here rather than routed on.
            if let Some(protected_b64) = value.protected.as_ref().and_then(|p| p.as_str())
                && let Ok(protected_bytes) = BASE64_URL_SAFE_NO_PAD.decode(protected_b64)
                && let Ok(header) = serde_json::from_slice::<serde_json::Value>(&protected_bytes)
                && let Some(alg) = header.get("alg").and_then(|a| a.as_str())
                && alg.contains("1PU")
            {
                authenticated = true;
                let skid = authcrypt_skid(protected_b64)?;
                from_did = Some(did_part(&skid));
                sender_kid = Some(skid);
            }

            Ok(MetaEnvelope {
                raw: message.to_string(),
                sha256_hash,
                to_did,
                from_did,
                metadata: EnvelopeMetadata {
                    encrypted: true,
                    authenticated,
                },
                kind: EnvelopeKind::Jwe,
                recipient_kids,
                sender_kid,
            })
        } else if value.payload.is_some() && value.signatures.is_some() {
            // JWS envelope - signed but not encrypted
            Ok(MetaEnvelope {
                raw: message.to_string(),
                sha256_hash,
                to_did: None,
                from_did: None,
                metadata: EnvelopeMetadata {
                    encrypted: false,
                    authenticated: false,
                },
                kind: EnvelopeKind::Jws,
                recipient_kids: Vec::new(),
                sender_kid: None,
            })
        } else if value.typ.is_some() {
            // Plaintext message
            let to_did = value
                .to
                .as_ref()
                .and_then(|t| t.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let from_did = value
                .from
                .as_ref()
                .and_then(|f| f.as_str())
                .map(|s| s.to_string());

            Ok(MetaEnvelope {
                raw: message.to_string(),
                sha256_hash,
                to_did,
                from_did,
                metadata: EnvelopeMetadata {
                    encrypted: false,
                    authenticated: false,
                },
                kind: EnvelopeKind::Plaintext,
                recipient_kids: Vec::new(),
                sender_kid: None,
            })
        } else {
            Err("Cannot detect message format: expected JWE, JWS, or plaintext".to_string())
        }
    }

    /// Unpack (decrypt) this envelope, using what `new()` extracted.
    pub async fn unpack<S: SecretsResolver>(
        &self,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
    ) -> Result<(Message, UnpackMetadata), String> {
        match self.kind {
            EnvelopeKind::Jwe => self.unpack_jwe(did_resolver, secrets_resolver).await,
            EnvelopeKind::Jws => unpack_jws(&self.raw, &self.sha256_hash, did_resolver).await,
            EnvelopeKind::Plaintext => {
                let msg = Message::from_json(self.raw.as_bytes())
                    .map_err(|e| format!("Cannot parse plaintext message: {e}"))?;
                let mut metadata = UnpackMetadata::default();
                metadata.sha256_hash = self.sha256_hash.clone();
                Ok((msg, metadata))
            }
        }
    }

    /// Decrypt a JWE using the pre-parsed JSON and pre-extracted sender DID.
    async fn unpack_jwe<S: SecretsResolver>(
        &self,
        did_resolver: &DIDCacheClient,
        secrets_resolver: &S,
    ) -> Result<(Message, UnpackMetadata), String> {
        let mut recipient_kid_str = String::new();
        let mut recipient_private: Option<PrivateKeyAgreement> = None;

        for kid in &self.recipient_kids {
            if let Some(secret) = secrets_resolver.get_secret(kid).await {
                let Some(curve) = secret.get_key_type().key_agreement_curve() else {
                    continue;
                };
                match PrivateKeyAgreement::from_raw_bytes(curve, secret.get_private_bytes()) {
                    Ok(pk) => {
                        recipient_kid_str = kid.to_string();
                        recipient_private = Some(pk);
                        break;
                    }
                    Err(_) => continue,
                }
            }
        }

        let recipient_private =
            recipient_private.ok_or("No local secret matches any JWE recipient")?;

        // The sender key is resolved for exactly the `skid` the header binds,
        // and `decrypt` is told which key id it belongs to, so the key used and
        // the sender reported are the same.
        let sender_public = match &self.sender_kid {
            Some(skid) => resolve_did_key_agreement_by_skid(skid, did_resolver).await,
            None => None,
        };
        let sender = self
            .sender_kid
            .as_deref()
            .zip(sender_public.as_ref())
            .map(|(kid, public)| SenderKey::new(kid, public));

        let decrypted = decrypt_layer(
            &self.raw,
            &recipient_kid_str,
            &recipient_private,
            sender,
            secrets_resolver,
        )
        .await
        .map_err(|e| format!("Couldn't decrypt message: {e}"))?;
        let mut all_layers_pq = decrypted.is_post_quantum();

        // Seed metadata from the OUTER JWE layer. `authenticated`/`sign_from`
        // may be promoted below if the decrypted plaintext is itself a signed
        // JWS or a nested authcrypt JWE (the regression this fixes: the old
        // shim stopped here and mis-classified those as anonymous).
        let mut metadata = UnpackMetadata::default();
        metadata.encrypted = true;
        metadata.authenticated = decrypted.authenticated;
        metadata.anonymous_sender = !decrypted.authenticated;
        metadata.encrypted_from_kid = decrypted.sender_kid;
        metadata.encrypted_to_kids = vec![decrypted.recipient_kid];
        metadata.sha256_hash = self.sha256_hash.clone();

        // Record the outer encryption layer, then let the recursion append any
        // nested ones, so the whole stack can be classified once at the end.
        let mut layers = vec![CryptoLayer::Encrypted(if decrypted.authenticated {
            EncLayerKind::Authcrypt
        } else {
            EncLayerKind::Anoncrypt
        })];

        let msg = recurse_decrypted_plaintext(
            &decrypted.plaintext,
            &recipient_kid_str,
            &recipient_private,
            did_resolver,
            secrets_resolver,
            &mut metadata,
            0,
            &mut layers,
            &mut all_layers_pq,
        )
        .await?;
        // Hybrid post-quantum only when every encryption layer was.
        metadata.post_quantum = all_layers_pq;

        self.report_wrapping(&layers, &msg);

        Ok((msg, metadata))
    }

    /// Classify the envelope's layer stack and **warn** when it falls outside
    /// the DIDComm-defined wrapping taxonomy.
    ///
    /// Observability only — nothing is rejected here. The mediator relays for
    /// third-party senders whose layering it does not control, so rejecting a
    /// non-conformant envelope would drop traffic that works today. Logging it
    /// first shows what is actually in flight; enforcement can follow once the
    /// picture is known.
    ///
    /// The warning names *what* is wrong (the observed layer stack, outermost
    /// first) and *who* it is between, so an operator can act on it without
    /// having to correlate against anything else.
    fn report_wrapping(&self, layers: &[CryptoLayer], msg: &Message) {
        // Keyed pseudonyms, never the DIDs or their hashes.
        let did_hash = |did: &str| crate::log_events::did_log(did).to_string();

        if MessageWrappingType::classify(layers).is_some() {
            return;
        }

        // Prefer the cryptographically-evidenced sender (the authcrypt `skid`)
        // over the message's self-asserted `from`, and say which one is shown —
        // on a non-conformant envelope the difference is exactly what matters.
        let (sender_hash, sender_source) = match (self.from_did.as_deref(), msg.from.as_deref()) {
            (Some(skid_did), _) => (did_hash(skid_did), "authcrypt skid"),
            (None, Some(from)) => (did_hash(from), "unauthenticated `from` claim"),
            (None, None) => ("<anonymous>".to_string(), "no sender evidence"),
        };
        let recipient_hash = self
            .to_did
            .as_deref()
            .map_or_else(|| "<unknown>".to_string(), did_hash);
        // The message id and type are attacker-influenced: Debug fields escape
        // control characters, so a crafted value cannot forge log lines, and
        // `cut` bounds its length.
        warn!(
            sender = %sender_hash,
            sender_source = %sender_source,
            recipient = %recipient_hash,
            message_id = ?crate::log_events::cut(&msg.id),
            message_type = ?crate::log_events::cut(&msg.typ),
            layers = %describe_layers(layers),
            sha256_hash = %self.sha256_hash,
            "Non-conformant DIDComm envelope layering accepted (observability only, not \
             rejected): the layer stack above is outside the DIDComm v2 wrapping taxonomy, \
             so this message does not correspond to any defined combination of \
             authcrypt/anoncrypt/sign. Defined forms are authcrypt(plaintext), \
             anoncrypt(plaintext), sign(plaintext), authcrypt(sign(plaintext)), \
             anoncrypt(sign(plaintext)) and anoncrypt(authcrypt(plaintext)). Common causes: \
             a signature applied outside the encryption instead of inside, a repeated \
             encryption layer, or nesting deeper than two crypto layers"
        );
    }
}

/// Render a layer stack outermost-first as `anoncrypt(authcrypt(sign(...)))`,
/// so a warning shows the actual shape rather than a debug dump.
fn describe_layers(layers: &[CryptoLayer]) -> String {
    if layers.is_empty() {
        return "plaintext".to_string();
    }
    let mut out = String::new();
    for layer in layers {
        out.push_str(match layer {
            CryptoLayer::Sign => "sign(",
            CryptoLayer::Encrypted(EncLayerKind::Authcrypt) => "authcrypt(",
            CryptoLayer::Encrypted(EncLayerKind::Anoncrypt) => "anoncrypt(",
        });
    }
    out.push_str("plaintext");
    out.push_str(&")".repeat(layers.len()));
    out
}

/// Maximum nested-envelope depth we will peel, bounding decrypt/verify work
/// against a maliciously deeply-nested message.
const MAX_NEST_DEPTH: u8 = 8;

/// Interpret a decrypted JWE plaintext and recurse into any nested envelope,
/// promoting `metadata` as authentication/signature evidence is recovered.
///
/// Three shapes can appear inside a decrypted JWE:
/// - a plaintext DIDComm `Message` (has `type`),
/// - a JWS (sign-then-encrypt — has `payload`+`signatures`), or
/// - another JWE (anoncrypt(authcrypt(..)) — has `ciphertext`+`recipients`).
///
/// `recipient_private`/`recipient_kid` are the SAME local recipient key used
/// for the outer layer, reused to peel a nested JWE addressed to us.
#[allow(clippy::too_many_arguments)]
async fn recurse_decrypted_plaintext<S: SecretsResolver>(
    plaintext: &[u8],
    recipient_kid: &str,
    recipient_private: &PrivateKeyAgreement,
    did_resolver: &DIDCacheClient,
    secrets_resolver: &S,
    metadata: &mut UnpackMetadata,
    depth: u8,
    layers: &mut Vec<CryptoLayer>,
    all_layers_pq: &mut bool,
) -> Result<Message, String> {
    if depth >= MAX_NEST_DEPTH {
        return Err(format!(
            "nested DIDComm envelope exceeds max depth {MAX_NEST_DEPTH}"
        ));
    }
    // Anything that isn't valid JSON can only be a bare Message attempt.
    let value: serde_json::Value = match serde_json::from_slice(plaintext) {
        Ok(v) => v,
        Err(_) => {
            return Message::from_json(plaintext)
                .map_err(|e| format!("Cannot parse decrypted message: {e}"));
        }
    };

    if value.get("payload").is_some() && value.get("signatures").is_some() {
        // Nested JWS: sign-then-encrypt. Verify the inner signature with the
        // signer's resolved key (Ed25519/EdDSA, P-256/ES256, secp256k1/ES256K,
        // or ML-DSA-44/65/87 with the `post-quantum` feature) and attribute
        // non-repudiation. Never trust the kid without verifying — a bad
        // signature must error.
        let jws_str = std::str::from_utf8(plaintext)
            .map_err(|e| format!("Inner JWS is not valid UTF-8: {e}"))?;
        layers.push(CryptoLayer::Sign);

        let (signer_kid, kid_from_protected) = extract_jws_signer_kid_with_provenance(&value)
            .ok_or("Inner JWS has no signer kid to resolve a verification key")?;
        // Refuse an in-transit-rewritable kid before it can steer an outbound
        // DID resolution (SSRF) — see `signer_kid_is_resolvable`.
        if !signer_kid_is_resolvable(&value, &signer_kid, kid_from_protected) {
            return Err(format!(
                "Inner JWS carries its signer kid only in the unprotected header, and \
                 '{signer_kid}' does not match the message `from`; refusing to resolve it"
            ));
        }
        let signer_did = did_part(&signer_kid);
        let alg = extract_jws_alg(&value).unwrap_or_default();
        let verified = verify_inner_jws(jws_str, &alg, &signer_did, &signer_kid, did_resolver)
            .await
            .map_err(|e| format!("Inner JWS signature verification failed: {e}"))?;
        metadata.non_repudiation = true;
        metadata.sign_from = verified.signer_kid.or(Some(signer_kid));
        return Message::from_json(&verified.payload)
            .map_err(|e| format!("Cannot parse verified JWS payload: {e}"));
    }

    if value.get("ciphertext").is_some() && value.get("recipients").is_some() {
        // Nested JWE: anoncrypt(authcrypt(..)). Decrypt the inner layer with
        // the same local recipient key, resolving the inner sender's
        // key-agreement key (from skid/apu) so ECDH-1PU authcrypt is recovered.
        let inner_str = std::str::from_utf8(plaintext)
            .map_err(|e| format!("Inner JWE is not valid UTF-8: {e}"))?;
        let inner_sender_kid = inner_jwe_sender_kid(&value)?;
        let inner_sender_public = match &inner_sender_kid {
            Some(skid) => resolve_did_key_agreement_by_skid(skid, did_resolver).await,
            None => None,
        };
        let inner_sender = inner_sender_kid
            .as_deref()
            .zip(inner_sender_public.as_ref())
            .map(|(kid, public)| SenderKey::new(kid, public));
        let inner = decrypt_layer(
            inner_str,
            recipient_kid,
            recipient_private,
            inner_sender,
            secrets_resolver,
        )
        .await
        .map_err(|e| format!("Couldn't decrypt nested JWE: {e}"))?;
        *all_layers_pq &= inner.is_post_quantum();

        layers.push(CryptoLayer::Encrypted(if inner.authenticated {
            EncLayerKind::Authcrypt
        } else {
            EncLayerKind::Anoncrypt
        }));

        if inner.authenticated {
            metadata.authenticated = true;
            metadata.anonymous_sender = false;
            metadata.encrypted_from_kid = inner.sender_kid.clone();
        }

        // The inner plaintext may itself be a Message or a JWS — recurse.
        return Box::pin(recurse_decrypted_plaintext(
            &inner.plaintext,
            recipient_kid,
            recipient_private,
            did_resolver,
            secrets_resolver,
            metadata,
            depth + 1,
            layers,
            all_layers_pq,
        ))
        .await;
    }

    // Plaintext DIDComm message (`type`), or a best-effort parse otherwise.
    Message::from_json(plaintext).map_err(|e| format!("Cannot parse decrypted message: {e}"))
}

/// Decrypt one JWE layer addressed to `recipient_kid`.
///
/// A hybrid post-quantum envelope (`ECDH-ES+MLKEM{768,1024}+A256KW` /
/// `ECDH-1PU+MLKEM{768,1024}+A256KW`) names the recipient's ML-KEM key by
/// `pq_kid`; exactly that local secret is loaded, and only if it is a key of
/// the same DID as `recipient_kid`. A classical envelope decrypts as before.
/// Without the `post-quantum` feature a hybrid envelope is refused.
async fn decrypt_layer<S: SecretsResolver>(
    jwe: &str,
    recipient_kid: &str,
    recipient_private: &PrivateKeyAgreement,
    sender: Option<SenderKey<'_>>,
    secrets_resolver: &S,
) -> Result<DecryptedJwe, String> {
    #[cfg(feature = "post-quantum")]
    {
        use affinidi_messaging_didcomm::jwe::decrypt::{decrypt_bound_pq_for, recipient_pq_kid};
        if let Some(pq_kid) = recipient_pq_kid(jwe, recipient_kid).map_err(|e| e.to_string())? {
            let pq_private = ml_kem_secret(&pq_kid, recipient_kid, secrets_resolver).await?;
            return decrypt_bound_pq_for(
                jwe,
                recipient_kid,
                recipient_private,
                &pq_private,
                sender,
            )
            .map_err(|e| e.to_string());
        }
    }
    #[cfg(not(feature = "post-quantum"))]
    let _ = secrets_resolver;
    decrypt_bound(jwe, recipient_kid, recipient_private, sender).map_err(|e| e.to_string())
}

/// The local ML-KEM secret (ML-KEM-768 or ML-KEM-1024) a hybrid envelope
/// names for `recipient_kid`. The envelope's `alg` must match its parameter
/// set; `decrypt_bound_pq_for` refuses a mismatch.
#[cfg(feature = "post-quantum")]
async fn ml_kem_secret<S: SecretsResolver>(
    pq_kid: &str,
    recipient_kid: &str,
    secrets_resolver: &S,
) -> Result<affinidi_crypto::ml_kem::MlKemPrivateKey, String> {
    use affinidi_crypto::ml_kem::{MlKemPrivateKey, ParameterSet};
    if did_part(pq_kid) != did_part(recipient_kid) {
        return Err(format!(
            "post-quantum envelope: pq_kid '{pq_kid}' is not a key of the recipient \
             '{recipient_kid}'"
        ));
    }
    let secret = secrets_resolver
        .get_secret(pq_kid)
        .await
        .ok_or_else(|| format!("post-quantum envelope: no local ML-KEM secret for {pq_kid}"))?;
    let set = ParameterSet::from_key_type(secret.get_key_type())
        .ok_or_else(|| format!("post-quantum envelope: {pq_kid} is not an ML-KEM key"))?;
    MlKemPrivateKey::from_bytes(set, secret.get_private_bytes())
        .map_err(|_| format!("post-quantum envelope: the {set} secret {pq_kid} is unusable"))
}

/// Extract the signer kid from a parsed JWS (General JSON Serialization).
/// Prefers the integrity-protected header, falling back to the per-signature
/// unprotected header (where credo-ts / didcomm-python place the kid).
/// Extract the signer kid from a parsed JWS (General JSON Serialization),
/// reporting whether it came from the **integrity-protected** header (`true`) or
/// the per-signature *unprotected* one (`false`). The protected header takes
/// precedence.
///
/// SECURITY: the unprotected header is outside the JWS signing input, so **any
/// intermediary** — a relay, a peer mediator — can rewrite it in transit without
/// invalidating the signature. Since resolving a signer DID is an outbound
/// network fetch for `did:web`, and it happens *before* the signature is
/// verified, an unprotected kid is an SSRF primitive: it lets a party who cannot
/// forge a signature at all choose which host this mediator contacts. Callers
/// must therefore gate resolution on the provenance — see
/// [`signer_kid_is_resolvable`].
fn extract_jws_signer_kid_with_provenance(jws: &serde_json::Value) -> Option<(String, bool)> {
    let sig = jws.get("signatures")?.as_array()?.first()?;

    // Protected header (base64url-encoded JSON) takes precedence.
    if let Some(protected_b64) = sig.get("protected").and_then(|p| p.as_str())
        && let Ok(bytes) = BASE64_URL_SAFE_NO_PAD.decode(protected_b64)
        && let Ok(header) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(kid) = header.get("kid").and_then(|k| k.as_str())
    {
        return Some((kid.to_string(), true));
    }

    // Fall back to the unprotected per-signature header.
    sig.get("header")
        .and_then(|h| h.get("kid"))
        .and_then(|k| k.as_str())
        .map(|s| (s.to_string(), false))
}

/// The `from` DID of a JWS payload, if the payload is a readable DIDComm
/// plaintext. The payload *is* covered by the signature, so unlike the
/// unprotected header it cannot be rewritten in transit.
fn jws_payload_from(jws: &serde_json::Value) -> Option<String> {
    let payload_b64 = jws.get("payload")?.as_str()?;
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let msg: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    msg.get("from")?.as_str().map(|s| s.to_string())
}

/// Whether a signer kid may be turned into a (networked) DID resolution.
///
/// A **protected** kid always may: it is inside the signing input, so it is the
/// original sender's own choice and cannot be altered in transit. That a claimed
/// sender causes its own DID to be resolved is inherent to DID messaging.
///
/// An **unprotected** kid may only when it names the same DID as the signed
/// payload's `from`. That binding is what removes the SSRF: an intermediary
/// rewriting the kid no longer redirects the fetch, it merely makes the
/// signature unattributable and the message is rejected — at zero outbound
/// requests. A payload with no readable `from` offers nothing to bind against,
/// so an unprotected kid is refused there too.
fn signer_kid_is_resolvable(
    jws: &serde_json::Value,
    signer_kid: &str,
    from_protected: bool,
) -> bool {
    if from_protected {
        return true;
    }
    jws_payload_from(jws).is_some_and(|from| did_part(&from) == did_part(signer_kid))
}

/// Extract the JWS signature algorithm (`alg`) from the first signature's
/// integrity-protected header. Returns `None` if absent/undecodable.
fn extract_jws_alg(jws: &serde_json::Value) -> Option<String> {
    let sig = jws.get("signatures")?.as_array()?.first()?;
    let protected_b64 = sig.get("protected").and_then(|p| p.as_str())?;
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(protected_b64).ok()?;
    let header: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    header
        .get("alg")
        .and_then(|a| a.as_str())
        .map(|s| s.to_string())
}

/// Whether `alg` is one this mediator verifies a JWS under: `EdDSA` /
/// `Ed25519`, `ES256`, `ES256K`, and, with the `post-quantum` feature, the
/// RFC 9964 ML-DSA `alg`s. Checked before the signer's DID is resolved, so an
/// unknown `alg` (`none` included) costs no resolution.
fn is_verifiable_jws_alg(alg: &str) -> bool {
    let classical = matches!(alg, "EdDSA" | "Ed25519" | "ES256" | "ES256K");
    #[cfg(feature = "post-quantum")]
    let classical_or_pq = classical || MlDsaParameterSet::from_alg(alg).is_some();
    #[cfg(not(feature = "post-quantum"))]
    let classical_or_pq = classical;
    classical_or_pq
}

/// Verify an inner/top-level JWS under the signer's key, resolved from their
/// DID document.
///
/// An ML-DSA key (Multikey `0x1210`–`0x1212`, or an RFC 9964 AKP JWK) fixes
/// the parameter set itself: the header `alg` is only checked against it, so a
/// header cannot choose the algorithm a key is verified under. A classical key
/// is verified under the `alg` it was resolved for: `EdDSA`/`Ed25519`
/// (Ed25519), `ES256` (P-256) or `ES256K` (secp256k1), and the key must be of
/// that family. Any other `alg`, including `none` and a missing or
/// undecodable one, is rejected before anything is resolved.
async fn verify_inner_jws(
    jws_str: &str,
    alg: &str,
    signer_did: &str,
    signer_kid: &str,
    did_resolver: &DIDCacheClient,
) -> Result<VerifiedJws, String> {
    if !is_verifiable_jws_alg(alg) {
        return Err(format!(
            "Unsupported JWS signature algorithm {alg:?} (expected {SUPPORTED_JWS_ALGS})"
        ));
    }
    let vm = resolve_authentication_vm(signer_did, Some(signer_kid), did_resolver).await;

    #[cfg(feature = "post-quantum")]
    {
        if let Some((parameter_set, public_key)) = vm.as_ref().and_then(ml_dsa_verification_key) {
            return verify_ml_dsa_bound(jws_str, signer_kid, parameter_set, &public_key)
                .map_err(|e| e.to_string());
        }
        if MlDsaParameterSet::from_alg(alg).is_some() {
            return Err(format!(
                "JWS alg {alg:?} names ML-DSA, but the verification key resolved for signer \
                 {signer_kid} is not an ML-DSA key"
            ));
        }
    }

    match alg {
        // `EdDSA` is the polymorphic JOSE alg (RFC 8037); `Ed25519` is its
        // fully-specified equivalent (draft-ietf-jose-fully-specified-algorithms).
        // Both denote Ed25519 signatures here.
        "EdDSA" | "Ed25519" => {
            let pubkey = vm
                .as_ref()
                .and_then(ed25519_verification_key)
                .ok_or_else(|| {
                    format!("Could not resolve Ed25519 verification key for signer {signer_kid}")
                })?;
            verify_signed_by(jws_str, signer_kid, VerifyKey::Ed25519(pubkey))
        }
        "ES256" => {
            let pubkey = vm
                .as_ref()
                .and_then(|vm| ecdsa_verification_key(vm, affinidi_encoding::P256_PUB, "P-256"))
                .ok_or_else(|| {
                    format!("Could not resolve P-256 verification key for signer {signer_kid}")
                })?;
            verify_signed_by(jws_str, signer_kid, VerifyKey::P256(pubkey))
        }
        "ES256K" => {
            let pubkey = vm
                .as_ref()
                .and_then(|vm| {
                    ecdsa_verification_key(vm, affinidi_encoding::SECP256K1_PUB, "secp256k1")
                })
                .ok_or_else(|| {
                    format!("Could not resolve secp256k1 verification key for signer {signer_kid}")
                })?;
            verify_signed_by(jws_str, signer_kid, VerifyKey::Secp256k1(pubkey))
        }
        other => Err(format!(
            "Unsupported JWS signature algorithm {other:?} (expected {SUPPORTED_JWS_ALGS})"
        )),
    }
}

/// The `alg`s [`verify_inner_jws`] accepts, for its refusal message.
#[cfg(feature = "post-quantum")]
const SUPPORTED_JWS_ALGS: &str = "EdDSA/Ed25519, ES256, ES256K, ML-DSA-44, ML-DSA-65 or ML-DSA-87";
#[cfg(not(feature = "post-quantum"))]
const SUPPORTED_JWS_ALGS: &str = "EdDSA/Ed25519, ES256, or ES256K";

/// Verify the signature by `signer_kid` under the key resolved for it; the
/// reported signer is `signer_kid`.
fn verify_signed_by(
    jws_str: &str,
    signer_kid: &str,
    key: VerifyKey,
) -> Result<VerifiedJws, String> {
    verify_bound(jws_str, SignerKey::new(signer_kid, &key)).map_err(|e| e.to_string())
}

/// The inner JWE's sender DID, from its bound `skid`.
#[cfg(test)]
fn inner_jwe_sender_did(jwe: &serde_json::Value) -> Result<Option<String>, String> {
    Ok(inner_jwe_sender_kid(jwe)?.map(|kid| did_part(&kid)))
}

/// The inner JWE's sender key id: its `skid` for authcrypt, once bound to its
/// `apu`; `None` for anoncrypt.
fn inner_jwe_sender_kid(jwe: &serde_json::Value) -> Result<Option<String>, String> {
    let protected_b64 = jwe
        .get("protected")
        .and_then(|p| p.as_str())
        .ok_or("Nested JWE has no protected header")?;
    let header =
        ProtectedHeader::from_base64url(protected_b64).map_err(|e| format!("Nested JWE: {e}"))?;
    header
        .authcrypt_sender_kid()
        .map(|skid| skid.map(str::to_string))
        .map_err(|e| format!("Nested JWE: {e}"))
}

/// The `skid` of an authcrypt protected header, once checked against its
/// `apu`. Any other authcrypt `alg` is refused.
fn authcrypt_skid(protected_b64: &str) -> Result<String, String> {
    ProtectedHeader::from_base64url(protected_b64)
        .and_then(|header| {
            header
                .authcrypt_sender_kid()
                .map(|skid| skid.map(str::to_string))
        })
        .map_err(|e| format!("Rejected authcrypt envelope: {e}"))?
        .ok_or_else(|| "Rejected authcrypt envelope: unsupported authcrypt alg".to_string())
}

/// Strip the `#fragment` from a DID URL, yielding the bare DID.
fn did_part(kid: &str) -> String {
    match kid.find('#') {
        Some(pos) => kid[..pos].to_string(),
        None => kid.to_string(),
    }
}

/// Standalone unpack for cases where MetaEnvelope is not used (backward compat).
pub async fn unpack<S: SecretsResolver>(
    message: &str,
    did_resolver: &DIDCacheClient,
    secrets_resolver: &S,
) -> Result<(Message, UnpackMetadata), String> {
    let envelope = MetaEnvelope::new(message, did_resolver).await?;
    envelope.unpack(did_resolver, secrets_resolver).await
}

/// Unpack a top-level (unencrypted) JWS. Resolves the signer's key, verifies
/// the signature ([`verify_inner_jws`]), and records `sign_from` — without this the message
/// is sender-authenticated but `sign_from` stays `None`, so the inbound
/// anonymous-envelope check wrongly rejects it.
async fn unpack_jws(
    msg_string: &str,
    sha256_hash: &str,
    did_resolver: &DIDCacheClient,
) -> Result<(Message, UnpackMetadata), String> {
    let value: serde_json::Value =
        serde_json::from_str(msg_string).map_err(|e| format!("Cannot parse JWS: {e}"))?;

    let (signer_kid, kid_from_protected) = extract_jws_signer_kid_with_provenance(&value)
        .ok_or("JWS has no signer kid to resolve a key")?;
    // This path is reachable *pre-authentication* (the mediator's
    // `/authenticate/*` handlers unpack before a session exists), so an
    // unprotected kid here would let any unauthenticated peer aim the mediator's
    // outbound DID resolution at a host of its choosing. Gate it on provenance
    // before resolving anything — see `signer_kid_is_resolvable`.
    if !signer_kid_is_resolvable(&value, &signer_kid, kid_from_protected) {
        return Err(format!(
            "JWS carries its signer kid only in the unprotected header, and \
             '{signer_kid}' does not match the message `from`; refusing to resolve it"
        ));
    }
    let signer_did = did_part(&signer_kid);
    let alg = extract_jws_alg(&value).unwrap_or_default();
    let verified = verify_inner_jws(msg_string, &alg, &signer_did, &signer_kid, did_resolver)
        .await
        .map_err(|e| format!("JWS signature verification failed: {e}"))?;

    let msg = Message::from_json(&verified.payload)
        .map_err(|e| format!("Cannot parse JWS payload: {e}"))?;

    let mut metadata = UnpackMetadata::default();
    metadata.non_repudiation = true;
    metadata.sign_from = verified.signer_kid.or(Some(signer_kid));
    metadata.sha256_hash = sha256_hash.to_string();

    Ok((msg, metadata))
}

/// Resolve the verification method a signer authenticates with: the exact
/// `prefer_kid` when it appears in the DID's authentication relationship,
/// otherwise the DID's first authentication key.
async fn resolve_authentication_vm(
    did: &str,
    prefer_kid: Option<&str>,
    did_resolver: &DIDCacheClient,
) -> Option<VerificationMethod> {
    // A signer key the cached document lacks may be a rotation the cache has
    // not seen yet: `resolve_for_kid` re-resolves once (bounded) before the
    // fallback below picks another key.
    let doc = match prefer_kid {
        Some(kid) => {
            crate::did_refresh::resolve_for_kid(did_resolver, did, kid, |doc| {
                doc.find_authentication(None).contains(&kid)
            })
            .await?
        }
        None => crate::lookups::document(did_resolver, did).await.ok()?.0,
    };
    let auth = doc.find_authentication(None);
    let kid = prefer_kid
        .filter(|k| auth.iter().any(|a| a == k))
        .map(|k| k.to_string())
        .or_else(|| auth.first().map(|k| k.to_string()))?;
    doc.get_verification_method(&kid).cloned()
}

/// A verification method's Ed25519 public key as raw 32 bytes.
///
/// Supports `publicKeyMultibase` (multikey, `ed25519-pub` codec) and
/// `publicKeyJwk` (`OKP`/`Ed25519`).
fn ed25519_verification_key(vm: &VerificationMethod) -> Option<[u8; 32]> {
    if let Some(multibase_value) = vm.property_set.get("publicKeyMultibase")
        && let Some(multibase_str) = multibase_value.as_str()
        && let Ok((codec, key_bytes)) = affinidi_encoding::decode_multikey_with_codec(multibase_str)
        && codec == affinidi_encoding::ED25519_PUB
        && key_bytes.len() == 32
    {
        return key_bytes.try_into().ok();
    }

    if let Some(jwk_value) = vm.property_set.get("publicKeyJwk")
        && jwk_value.get("kty").and_then(|v| v.as_str()) == Some("OKP")
        && jwk_value.get("crv").and_then(|v| v.as_str()) == Some("Ed25519")
        && let Some(x_b64) = jwk_value.get("x").and_then(|v| v.as_str())
        && let Ok(x_bytes) = BASE64_URL_SAFE_NO_PAD.decode(x_b64)
        && x_bytes.len() == 32
    {
        return x_bytes.try_into().ok();
    }

    None
}

/// A verification method's ECDSA public key as SEC1 bytes, shared by the
/// ES256 (P-256) and ES256K (secp256k1) paths — the curves differ only in
/// multicodec and JOSE `crv` name.
///
/// Supports `publicKeyMultibase` (multikey, `multicodec` — compressed SEC1)
/// and `publicKeyJwk` (`EC`/`jose_crv` — assembled into uncompressed SEC1).
fn ecdsa_verification_key(
    vm: &VerificationMethod,
    multicodec: u64,
    jose_crv: &str,
) -> Option<Vec<u8>> {
    if let Some(multibase_value) = vm.property_set.get("publicKeyMultibase")
        && let Some(multibase_str) = multibase_value.as_str()
        && let Ok((codec, key_bytes)) = affinidi_encoding::decode_multikey_with_codec(multibase_str)
        && codec == multicodec
    {
        // Multikey ECDSA points are compressed SEC1 (33 bytes).
        return Some(key_bytes);
    }

    if let Some(jwk_value) = vm.property_set.get("publicKeyJwk")
        && jwk_value.get("kty").and_then(|v| v.as_str()) == Some("EC")
        && jwk_value.get("crv").and_then(|v| v.as_str()) == Some(jose_crv)
        && let Some(x_b64) = jwk_value.get("x").and_then(|v| v.as_str())
        && let Some(y_b64) = jwk_value.get("y").and_then(|v| v.as_str())
        && let Ok(x_bytes) = BASE64_URL_SAFE_NO_PAD.decode(x_b64)
        && let Ok(y_bytes) = BASE64_URL_SAFE_NO_PAD.decode(y_b64)
        && x_bytes.len() == 32
        && y_bytes.len() == 32
    {
        // Assemble the uncompressed SEC1 point: 0x04 || x || y.
        let mut sec1 = Vec::with_capacity(65);
        sec1.push(0x04);
        sec1.extend_from_slice(&x_bytes);
        sec1.extend_from_slice(&y_bytes);
        return Some(sec1);
    }

    None
}

/// A verification method's ML-DSA public key and its parameter set, or `None`
/// when the method holds no ML-DSA key.
///
/// The parameter set is the key's own: the Multikey multicodec (`0x1210`
/// ML-DSA-44, `0x1211` ML-DSA-65, `0x1212` ML-DSA-87) or the RFC 9964 AKP
/// JWK's `alg`. `decode_public_key` checks the key is that set's length and
/// refuses an AKP JWK carrying `priv`.
#[cfg(feature = "post-quantum")]
fn ml_dsa_verification_key(vm: &VerificationMethod) -> Option<(MlDsaParameterSet, Vec<u8>)> {
    let (codec, public_key) = vm.decode_public_key().ok()?;
    let parameter_set = MlDsaParameterSet::from_public_codec(codec)?;
    (public_key.len() == parameter_set.public_key_len()).then_some((parameter_set, public_key))
}

/// Resolve the sender's key-agreement public key named by `skid` (a full DID
/// URL with `#fragment`). Only a key listed in the sender's `keyAgreement` is
/// accepted, and there is no fallback to another key: the key returned is the
/// one `skid` names, or none.
async fn resolve_did_key_agreement_by_skid(
    skid: &str,
    did_resolver: &DIDCacheClient,
) -> Option<PublicKeyAgreement> {
    let (did, fragment) = skid.split_once('#')?;
    if did.is_empty() || fragment.is_empty() {
        return None;
    }
    // A rotated key-agreement key the cached document lacks is re-resolved
    // once (bounded), not refused until the cache entry expires.
    let doc = crate::did_refresh::resolve_for_kid(did_resolver, did, skid, |doc| {
        lists_key_agreement(doc, skid)
    })
    .await?;
    resolve_public_key(&doc, skid)
}

/// Whether `kid` (absolute, or as a `#fragment` relative to the document)
/// names one of the document's `keyAgreement` entries.
fn lists_key_agreement(doc: &affinidi_did_common::Document, kid: &str) -> bool {
    let relative = kid.find('#').map(|pos| &kid[pos..]);
    doc.key_agreement.iter().any(|ka| {
        let id = match ka {
            VerificationRelationship::VerificationMethod(vm) => vm.id.as_str(),
            VerificationRelationship::Reference(id) => id.as_str(),
            _ => return false,
        };
        id == kid || Some(id) == relative
    })
}

/// The public key of the `keyAgreement` entry `kid` names, embedded or by
/// reference, absolute or as a `#fragment` relative to the document.
fn resolve_public_key(
    doc: &affinidi_did_common::Document,
    kid: &str,
) -> Option<PublicKeyAgreement> {
    let relative = kid.find('#').map(|pos| &kid[pos..]);
    let names_kid = |id: &str| id == kid || Some(id) == relative;
    let vm = doc.key_agreement.iter().find_map(|ka| match ka {
        VerificationRelationship::VerificationMethod(vm) if names_kid(vm.id.as_str()) => {
            Some(vm.as_ref())
        }
        VerificationRelationship::Reference(id) if names_kid(id) => doc
            .get_verification_method(kid)
            .or_else(|| relative.and_then(|relative| doc.get_verification_method(relative))),
        _ => None,
    })?;
    if let Some(jwk_value) = vm.property_set.get("publicKeyJwk") {
        return PublicKeyAgreement::from_jwk(jwk_value).ok();
    }

    if let Some(multibase_value) = vm.property_set.get("publicKeyMultibase")
        && let Some(multibase_str) = multibase_value.as_str()
    {
        let (codec, key_bytes) =
            affinidi_encoding::decode_multikey_with_codec(multibase_str).ok()?;
        let curve = match codec {
            affinidi_encoding::X25519_PUB => Curve::X25519,
            affinidi_encoding::P256_PUB => Curve::P256,
            affinidi_encoding::SECP256K1_PUB => Curve::K256,
            affinidi_encoding::P384_PUB => Curve::P384,
            affinidi_encoding::P521_PUB => Curve::P521,
            _ => return None,
        };
        return PublicKeyAgreement::from_raw_bytes(curve, &key_bytes).ok();
    }

    None
}

/// The ML-KEM key a DID document opts in to hybrid post-quantum DIDComm
/// with — ML-KEM-1024 when it lists one, else ML-KEM-768 — or `None` when it
/// does not opt in (no ML-KEM key in `keyAgreement`, or no
/// `didcomm/v2;env=pq-hybrid` accept profile).
#[cfg(feature = "post-quantum")]
fn pq_opt_in<'a>(
    doc: &affinidi_did_common::Document,
    ka_kids: &[&'a str],
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKemPublicKey)> {
    affinidi_did_common::key_negotiation::recipient_ml_kem_key(doc, ka_kids)
}

/// The recipient's ML-KEM key that authcrypt from the sender would add, or
/// `None` for classical authcrypt: hybrid only when **both** documents opt in.
/// [`pack_encrypted`] and [`authcrypt_hybrid_plan`] both decide by this.
#[cfg(feature = "post-quantum")]
fn authcrypt_pq_key<'a>(
    recipient: &affinidi_did_common::Document,
    recipient_ka_kids: &[&'a str],
    sender: &affinidi_did_common::Document,
    sender_ka_kids: &[&str],
) -> Option<(&'a str, affinidi_crypto::ml_kem::MlKemPublicKey)> {
    pq_opt_in(recipient, recipient_ka_kids).filter(|_| pq_opt_in(sender, sender_ka_kids).is_some())
}

/// What [`pack_encrypted`] would do for authcrypt from `from_did` to `to_did`,
/// as far as post-quantum protection goes, without packing anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthcryptHybridPlan {
    /// The recipient opts in to hybrid post-quantum DIDComm (an ML-KEM key in
    /// `keyAgreement` plus the `pq-hybrid` accept profile).
    pub recipient_opts_in: bool,
    /// The authcrypt would be hybrid: the recipient and the sender both opt in.
    pub hybrid: bool,
}

/// Answer, by the rule [`pack_encrypted`] packs by, whether authcrypt from
/// `from_did` to `to_did` would be hybrid post-quantum. Without the
/// `post-quantum` feature nothing is.
pub async fn authcrypt_hybrid_plan(
    to_did: &str,
    from_did: &str,
    did_resolver: &DIDCacheClient,
) -> Result<AuthcryptHybridPlan, String> {
    #[cfg(feature = "post-quantum")]
    {
        let recipient = did_resolver
            .resolve(to_did)
            .await
            .map_err(|e| format!("Failed to resolve recipient DID: {e}"))?;
        let sender = did_resolver
            .resolve(from_did)
            .await
            .map_err(|e| format!("Failed to resolve sender DID: {e}"))?;
        let recipient_kids = recipient.doc.find_key_agreement(None);
        let sender_kids = sender.doc.find_key_agreement(None);
        Ok(AuthcryptHybridPlan {
            recipient_opts_in: pq_opt_in(&recipient.doc, &recipient_kids).is_some(),
            hybrid: authcrypt_pq_key(&recipient.doc, &recipient_kids, &sender.doc, &sender_kids)
                .is_some(),
        })
    }
    #[cfg(not(feature = "post-quantum"))]
    {
        let _ = (to_did, from_did, did_resolver);
        Ok(AuthcryptHybridPlan {
            recipient_opts_in: false,
            hybrid: false,
        })
    }
}

/// Pack (encrypt) a message for a recipient.
///
/// Key selection negotiates a **shared curve** between sender and recipient
/// rather than blindly taking each side's first `keyAgreement` key. A DID
/// document may advertise several key-agreement keys on different curves
/// (e.g. the mediator offers X25519 first and P-256 second, while a P-256
/// client offers only P-256); picking `first()` on both sides caused
/// `curve mismatch between private and public keys` when the curves differed.
/// The negotiation mirrors `affinidi-did-authentication`'s pack path and the
/// messaging SDK, all delegating to `affinidi_did_common::key_negotiation`.
pub async fn pack_encrypted<S: SecretsResolver>(
    message: &Message,
    to_did: &str,
    from_did: Option<&str>,
    did_resolver: &DIDCacheClient,
    secrets_resolver: &S,
) -> Result<(String, PackEncryptedMetadata), String> {
    // Resolve recipient's advertised key agreement keys.
    let recipient_doc = did_resolver
        .resolve(to_did)
        .await
        .map_err(|e| format!("Failed to resolve recipient DID: {e}"))?;
    let recipient_ka_kids = recipient_doc.doc.find_key_agreement(None);
    if recipient_ka_kids.is_empty() {
        return Err("Recipient has no key agreement key".to_string());
    }

    if let Some(from) = from_did {
        // Authcrypt: enumerate the sender's *usable* key-agreement keys (those
        // we hold a secret for, on a supported curve) so negotiation can pick a
        // curve the recipient also offers, instead of only the sender's first.
        let sender_doc = did_resolver
            .resolve(from)
            .await
            .map_err(|e| format!("Failed to resolve sender DID: {e}"))?;
        let sender_ka_kids = sender_doc.doc.find_key_agreement(None);

        let mut sender_keys: Vec<(&str, PrivateKeyAgreement, Curve)> = Vec::new();
        // Track why each advertised key was skipped, so a "no usable key" error
        // can show what the sender advertised vs. what was actually usable.
        let mut skipped: Vec<String> = Vec::new();
        for &kid in &sender_ka_kids {
            let Some(secret) = secrets_resolver.get_secret(kid).await else {
                skipped.push(format!("{kid} (no secret held)"));
                continue;
            };
            let key_type = secret.get_key_type();
            let Some(curve) = key_type.key_agreement_curve() else {
                skipped.push(format!("{kid} (unsupported key type: {key_type:?})"));
                continue;
            };
            match PrivateKeyAgreement::from_raw_bytes(curve, secret.get_private_bytes()) {
                Ok(private) => sender_keys.push((kid, private, curve)),
                Err(e) => skipped.push(format!("{kid} (invalid key material: {e})")),
            }
        }
        if sender_keys.is_empty() {
            return Err(format!(
                "Sender has no usable key-agreement key (a usable key needs a held \
                 secret on a supported curve). Advertised: [{}]; unusable: [{}]",
                sender_ka_kids.join(", "),
                skipped.join("; "),
            ));
        }
        let sender_curves: Vec<Curve> = sender_keys.iter().map(|(_, _, c)| *c).collect();

        let pairing = negotiate_authcrypt(
            &sender_curves,
            &recipient_doc.doc,
            &recipient_ka_kids,
            &DEFAULT_CURVE_PREFERENCE,
        )
        .map_err(|e| e.to_string())?;

        // The negotiated curve was drawn from `sender_curves`, so a matching
        // sender key should always be present.
        let (sender_kid, sender_private, _) = sender_keys
            .iter()
            .find(|(_, _, c)| *c == pairing.curve)
            .ok_or("internal error: negotiated curve has no matching sender key")?;

        // Hybrid post-quantum authcrypt only when both DID documents opt in
        // (an ML-KEM key plus the pq-hybrid accept profile); otherwise
        // standard DIDComm v2.1.
        #[cfg(feature = "post-quantum")]
        let pq = authcrypt_pq_key(
            &recipient_doc.doc,
            &recipient_ka_kids,
            &sender_doc.doc,
            &sender_ka_kids,
        );
        #[cfg(not(feature = "post-quantum"))]
        let pq: Option<()> = None;

        let packed = match pq {
            #[cfg(feature = "post-quantum")]
            Some((pq_kid, pq_public)) => {
                use affinidi_messaging_didcomm::jwe::encrypt::{PqRecipient, authcrypt_pq_for};
                let plaintext = message
                    .to_json()
                    .map_err(|e| format!("Failed to serialize message: {e}"))?;
                authcrypt_pq_for(
                    &plaintext,
                    sender_kid,
                    sender_private,
                    &[PqRecipient {
                        kid: pairing.recipient_kid,
                        public: &pairing.recipient_pub,
                        pq_kid,
                        pq_public: &pq_public,
                    }],
                )
            }
            _ => {
                let recipients: Vec<(&str, &PublicKeyAgreement)> =
                    vec![(pairing.recipient_kid, &pairing.recipient_pub)];
                pack_encrypted_authcrypt(message, sender_kid, sender_private, &recipients)
            }
        }
        .map_err(|e| format!("Failed to pack authcrypt: {e}"))?;

        let metadata = PackEncryptedMetadata {
            from_kid: Some(sender_kid.to_string()),
            to_kids: vec![pairing.recipient_kid.to_string()],
            ..Default::default()
        };

        Ok((packed, metadata))
    } else {
        // Anoncrypt: pick the recipient's most-preferred usable curve.
        let (recipient_kid, recipient_public) = select_anoncrypt_key(
            &recipient_doc.doc,
            &recipient_ka_kids,
            &DEFAULT_CURVE_PREFERENCE,
        )
        .map_err(|e| e.to_string())?;

        // Hybrid post-quantum anoncrypt when the recipient's DID document
        // opts in; there is no sender to check.
        #[cfg(feature = "post-quantum")]
        let pq = pq_opt_in(&recipient_doc.doc, &recipient_ka_kids);
        #[cfg(not(feature = "post-quantum"))]
        let pq: Option<()> = None;

        let packed = match pq {
            #[cfg(feature = "post-quantum")]
            Some((pq_kid, pq_public)) => {
                use affinidi_messaging_didcomm::jwe::encrypt::{PqRecipient, anoncrypt_pq_for};
                let plaintext = message
                    .to_json()
                    .map_err(|e| format!("Failed to serialize message: {e}"))?;
                anoncrypt_pq_for(
                    &plaintext,
                    &[PqRecipient {
                        kid: recipient_kid,
                        public: &recipient_public,
                        pq_kid,
                        pq_public: &pq_public,
                    }],
                )
            }
            _ => {
                let recipients: Vec<(&str, &PublicKeyAgreement)> =
                    vec![(recipient_kid, &recipient_public)];
                pack_encrypted_anoncrypt(message, &recipients)
            }
        }
        .map_err(|e| format!("Failed to pack anoncrypt: {e}"))?;

        let metadata = PackEncryptedMetadata {
            to_kids: vec![recipient_kid.to_string()],
            ..Default::default()
        };

        Ok((packed, metadata))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// base64url-encode a JSON value as a JWS/JWE protected header.
    fn protected_b64(v: &serde_json::Value) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn did_part_strips_fragment() {
        assert_eq!(did_part("did:example:alice#key-1"), "did:example:alice");
        assert_eq!(did_part("did:example:alice"), "did:example:alice");
    }

    #[test]
    fn jws_signer_kid_prefers_protected_header() {
        let protected =
            protected_b64(&json!({"alg": "ES256", "kid": "did:example:alice#protected"}));
        let jws = json!({
            "payload": "e30",
            "signatures": [{
                "protected": protected,
                "header": {"kid": "did:example:mallory#unprotected"},
                "signature": "AA"
            }]
        });
        assert_eq!(
            extract_jws_signer_kid_with_provenance(&jws),
            Some(("did:example:alice#protected".to_string(), true)),
            "integrity-protected kid must win over the unprotected one, and be \
             reported as protected"
        );
    }

    #[test]
    fn jws_signer_kid_falls_back_to_unprotected() {
        // Protected header carries only alg (no kid) — credo-ts / didcomm-python shape.
        let protected = protected_b64(&json!({"alg": "EdDSA"}));
        let jws = json!({
            "payload": "e30",
            "signatures": [{
                "protected": protected,
                "header": {"kid": "did:example:alice#unprotected"},
                "signature": "AA"
            }]
        });
        assert_eq!(
            extract_jws_signer_kid_with_provenance(&jws),
            Some(("did:example:alice#unprotected".to_string(), false)),
            "the unprotected fallback must be reported as NOT integrity-protected, \
             so callers can refuse to resolve it"
        );
    }

    /// SSRF guard. The per-signature unprotected header is outside the signing
    /// input, so any intermediary can rewrite the signer kid in transit without
    /// invalidating the signature. Resolving a signer DID is an outbound
    /// `did:web` fetch and happens *before* verification — and this path is
    /// reachable pre-authentication — so an unprotected kid may only be resolved
    /// when it names the same DID as the signed payload's `from`.
    #[test]
    fn unprotected_signer_kid_is_only_resolvable_when_it_matches_from() {
        // Payload is signed over, so `from` cannot be rewritten in transit.
        let payload = BASE64_URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({"from": "did:example:alice", "type": "x"})).unwrap(),
        );
        let jws = json!({
            "payload": payload,
            "signatures": [{
                "protected": protected_b64(&json!({"alg": "EdDSA"})),
                "header": {"kid": "did:web:attacker.example.com#key-1"},
                "signature": "AA"
            }]
        });

        assert!(
            !signer_kid_is_resolvable(&jws, "did:web:attacker.example.com#key-1", false),
            "a rewritten unprotected kid must not be resolvable — that is the SSRF"
        );
        assert!(
            signer_kid_is_resolvable(&jws, "did:example:alice#key-1", false),
            "an unprotected kid matching the signed `from` stays resolvable (interop)"
        );
        assert!(
            signer_kid_is_resolvable(&jws, "did:web:attacker.example.com#key-1", true),
            "a protected kid is inside the signing input and is always resolvable"
        );
    }

    /// A payload with no readable `from` gives nothing to bind an unprotected
    /// kid against, so it must be refused rather than resolved optimistically.
    #[test]
    fn unprotected_signer_kid_refused_when_payload_has_no_from() {
        let payload =
            BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({"type": "x"})).unwrap());
        let jws = json!({
            "payload": payload,
            "signatures": [{
                "protected": protected_b64(&json!({"alg": "EdDSA"})),
                "header": {"kid": "did:web:attacker.example.com#key-1"},
                "signature": "AA"
            }]
        });
        assert!(!signer_kid_is_resolvable(
            &jws,
            "did:web:attacker.example.com#key-1",
            false
        ));
        // A non-JSON / undecodable payload likewise yields no `from`.
        let opaque = json!({
            "payload": "!!not-base64!!",
            "signatures": [{
                "protected": protected_b64(&json!({"alg": "EdDSA"})),
                "header": {"kid": "did:web:attacker.example.com#key-1"},
                "signature": "AA"
            }]
        });
        assert!(!signer_kid_is_resolvable(
            &opaque,
            "did:web:attacker.example.com#key-1",
            false
        ));
    }

    #[test]
    fn jws_alg_extracted_from_protected_header() {
        let protected = protected_b64(&json!({"alg": "ES256", "kid": "did:example:alice#p256"}));
        let jws =
            json!({"payload": "e30", "signatures": [{"protected": protected, "signature": "AA"}]});
        assert_eq!(extract_jws_alg(&jws).as_deref(), Some("ES256"));
    }

    #[test]
    fn jws_alg_none_when_protected_undecodable() {
        let jws = json!({"payload": "e30", "signatures": [{"protected": "!!not-base64!!", "signature": "AA"}]});
        assert_eq!(extract_jws_alg(&jws), None);
    }

    fn jwe_header(alg: &str, skid: Option<&str>, apu: Option<&str>) -> serde_json::Value {
        let mut header = json!({
            "alg": alg,
            "enc": "A256CBC-HS512",
            "apv": "YXB2",
            "epk": {"kty": "OKP", "crv": "X25519", "x": "AA"},
        });
        if let Some(skid) = skid {
            header["skid"] = json!(skid);
        }
        if let Some(apu) = apu {
            header["apu"] = json!(BASE64_URL_SAFE_NO_PAD.encode(apu));
        }
        json!({"protected": protected_b64(&header), "ciphertext": "x", "recipients": []})
    }

    #[test]
    fn inner_jwe_sender_did_from_bound_skid() {
        let kid = "did:example:bob#key-x25519";
        let jwe = jwe_header("ECDH-1PU+A256KW", Some(kid), Some(kid));
        assert_eq!(
            inner_jwe_sender_did(&jwe).unwrap().as_deref(),
            Some("did:example:bob")
        );
    }

    #[test]
    fn inner_jwe_without_skid_is_rejected() {
        let jwe = jwe_header("ECDH-1PU+A256KW", None, Some("did:example:carol#key-1"));
        assert!(inner_jwe_sender_did(&jwe).is_err());
    }

    #[test]
    fn inner_jwe_without_apu_is_rejected() {
        let jwe = jwe_header("ECDH-1PU+A256KW", Some("did:example:carol#key-1"), None);
        assert!(inner_jwe_sender_did(&jwe).is_err());
    }

    #[test]
    fn inner_jwe_with_skid_and_apu_naming_different_senders_is_rejected() {
        let jwe = jwe_header(
            "ECDH-1PU+A256KW",
            Some("did:example:mallory#key-1"),
            Some("did:example:alice#key-1"),
        );
        assert!(inner_jwe_sender_did(&jwe).is_err());
    }

    #[test]
    fn inner_jwe_sender_did_none_for_anoncrypt() {
        let jwe = jwe_header("ECDH-ES+A256KW", None, None);
        assert_eq!(inner_jwe_sender_did(&jwe).unwrap(), None);
    }

    #[tokio::test]
    async fn envelope_with_skid_and_apu_naming_different_senders_is_rejected() {
        let jwe = jwe_header(
            "ECDH-1PU+A256KW",
            Some("did:example:mallory#key-1"),
            Some("did:example:alice#key-1"),
        );
        let resolver = example_resolver(&[]).await;
        assert!(
            MetaEnvelope::new(&jwe.to_string(), &resolver)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn envelope_reports_the_bound_skid_as_sender() {
        let kid = "did:example:alice#key-1";
        let jwe = jwe_header("ECDH-1PU+A256KW", Some(kid), Some(kid));
        let resolver = example_resolver(&[]).await;
        let envelope = MetaEnvelope::new(&jwe.to_string(), &resolver)
            .await
            .unwrap();
        assert_eq!(envelope.from_did.as_deref(), Some("did:example:alice"));
        assert!(envelope.metadata.authenticated);
    }

    // ---------------------------------------------------------------------
    // Regression: `pack_encrypted` must negotiate a shared key-agreement
    // curve instead of blindly pairing each side's first `keyAgreement` key.
    //
    // Post-0.11.7, a P-256 client hit
    //   "Failed to pack authcrypt: key agreement failed: curve mismatch
    //    between private and public keys"
    // (ProblemReport code 47 / `e.p.message.pack`) when the mediator packed
    // its encrypted reply: the mediator advertises X25519 (`#key-1`) first
    // and P-256 (`#key-3`) second, so `.first()` paired the mediator's
    // X25519 secret with the client's only (P-256) key and ECDH failed.
    // ---------------------------------------------------------------------
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use affinidi_secrets_resolver::{SimpleSecretsResolver, secrets::Secret};

    /// A `did:example` key-agreement verification method (Multikey / multibase),
    /// referenced by id from the document's `keyAgreement` set.
    fn ka_vm(kid: &str, did: &str, secret: &Secret) -> serde_json::Value {
        json!({
            "id": kid,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": secret.get_public_keymultibase().unwrap(),
        })
    }

    /// A local DID cache seeded with the given `did:example` documents (no network).
    async fn example_resolver(docs: &[serde_json::Value]) -> DIDCacheClient {
        let mut client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("local DID cache client");
        for doc in docs {
            client
                .add_example_did(&doc.to_string())
                .expect("register example DID");
        }
        client
    }

    /// The `epk.crv` advertised in a packed authcrypt JWE's protected header —
    /// proves which curve the ECDH actually ran on.
    fn jwe_epk_crv(packed: &str) -> Option<String> {
        let jwe: serde_json::Value = serde_json::from_str(packed).ok()?;
        let protected = jwe["protected"].as_str()?;
        let hdr: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(protected).ok()?).ok()?;
        hdr["epk"]["crv"].as_str().map(str::to_string)
    }

    fn status_message(from: &str, to: &str, id: &str) -> Message {
        Message::build(
            id.to_string(),
            "https://didcomm.org/messagepickup/3.0/status".to_string(),
            json!({ "message_count": 0 }),
        )
        .from(from.to_string())
        .to(to.to_string())
        .finalize()
    }

    #[tokio::test]
    async fn pack_encrypted_negotiates_shared_curve_for_p256_client() {
        // Mediator: X25519 (`#key-1`) first, P-256 (`#key-3`) second — the
        // real mediator DID-document ordering.
        let mediator = "did:example:mediator";
        let med_x_kid = format!("{mediator}#key-1");
        let med_p_kid = format!("{mediator}#key-3");
        let med_x = Secret::generate_x25519(Some(&med_x_kid), None).unwrap();
        let med_p = Secret::generate_p256(Some(&med_p_kid), None).unwrap();

        // P-256-only client: the single shared curve is P-256.
        let client = "did:example:client";
        let cli_p_kid = format!("{client}#key-p256");
        let cli_p = Secret::generate_p256(Some(&cli_p_kid), None).unwrap();

        let mediator_doc = json!({
            "id": mediator,
            "verificationMethod": [
                ka_vm(&med_x_kid, mediator, &med_x),
                ka_vm(&med_p_kid, mediator, &med_p),
            ],
            "keyAgreement": [med_x_kid, med_p_kid],
        });
        let client_doc = json!({
            "id": client,
            "verificationMethod": [ka_vm(&cli_p_kid, client, &cli_p)],
            "keyAgreement": [cli_p_kid],
        });

        let resolver = example_resolver(&[mediator_doc, client_doc]).await;
        // The sender (mediator) holds both of its key-agreement secrets.
        let secrets = SimpleSecretsResolver::new(&[med_x, med_p]).await;

        let msg = status_message(mediator, client, "regression-curve-mismatch");
        let (packed, metadata) = pack_encrypted(&msg, client, Some(mediator), &resolver, &secrets)
            .await
            .expect("mediator must negotiate the shared P-256 curve, not fail on curve mismatch");

        // Negotiation must pick P-256 on BOTH sides — not the mediator's
        // first-listed X25519 key.
        assert_eq!(metadata.from_kid.as_deref(), Some(med_p_kid.as_str()));
        assert_eq!(metadata.to_kids, vec![cli_p_kid.clone()]);
        assert_eq!(jwe_epk_crv(&packed).as_deref(), Some("P-256"));
    }

    #[tokio::test]
    async fn pack_encrypted_reports_no_common_curve_cleanly() {
        // Mediator with ONLY X25519 key agreement + a P-256-only client: no
        // shared curve at all. The failure must be the negotiation error, not
        // the raw ECDH "curve mismatch between private and public keys".
        let mediator = "did:example:medx";
        let med_x_kid = format!("{mediator}#key-1");
        let med_x = Secret::generate_x25519(Some(&med_x_kid), None).unwrap();

        let client = "did:example:clip";
        let cli_p_kid = format!("{client}#key-p256");
        let cli_p = Secret::generate_p256(Some(&cli_p_kid), None).unwrap();

        let mediator_doc = json!({
            "id": mediator,
            "verificationMethod": [ka_vm(&med_x_kid, mediator, &med_x)],
            "keyAgreement": [med_x_kid],
        });
        let client_doc = json!({
            "id": client,
            "verificationMethod": [ka_vm(&cli_p_kid, client, &cli_p)],
            "keyAgreement": [cli_p_kid],
        });

        let resolver = example_resolver(&[mediator_doc, client_doc]).await;
        let secrets = SimpleSecretsResolver::new(&[med_x]).await;

        let msg = status_message(mediator, client, "regression-no-common-curve");
        let err = pack_encrypted(&msg, client, Some(mediator), &resolver, &secrets)
            .await
            .expect_err("no shared curve must fail");

        assert!(
            err.contains("no common key-agreement curve"),
            "expected the negotiation error, got: {err}"
        );
        assert!(
            !err.contains("curve mismatch between private and public keys"),
            "must not surface the raw ECDH mismatch string: {err}"
        );
    }

    /// A `messagepickup` status message with **no** `from` header — packed as
    /// anoncrypt when `pack_encrypted` is called with `from_did: None`.
    fn anoncrypt_message(to: &str, id: &str) -> Message {
        Message::build(
            id.to_string(),
            "https://didcomm.org/messagepickup/3.0/status".to_string(),
            json!({ "message_count": 0 }),
        )
        .to(to.to_string())
        .finalize()
    }

    #[tokio::test]
    async fn pack_encrypted_anoncrypt_uses_p256_for_p256_only_client() {
        // Anoncrypt sibling of the authcrypt regression: a mediator anoncrypt
        // reply (no `from`) to a P-256-only client must run ECDH-ES on P-256,
        // not choke selecting an absent/unusable X25519 key.
        let client = "did:example:anon-p256-client";
        let cli_p_kid = format!("{client}#key-p256");
        let cli_p = Secret::generate_p256(Some(&cli_p_kid), None).unwrap();

        let client_doc = json!({
            "id": client,
            "verificationMethod": [ka_vm(&cli_p_kid, client, &cli_p)],
            "keyAgreement": [cli_p_kid],
        });

        let resolver = example_resolver(&[client_doc]).await;
        // Anoncrypt has no sender side, so no secrets are required.
        let no_secrets: [Secret; 0] = [];
        let secrets = SimpleSecretsResolver::new(&no_secrets).await;

        let msg = anoncrypt_message(client, "regression-anoncrypt-p256");
        let (packed, metadata) = pack_encrypted(&msg, client, None, &resolver, &secrets)
            .await
            .expect("anoncrypt to a P-256-only client must pack");

        assert_eq!(metadata.to_kids, vec![cli_p_kid.clone()]);
        assert_eq!(jwe_epk_crv(&packed).as_deref(), Some("P-256"));
    }

    #[tokio::test]
    async fn pack_encrypted_anoncrypt_prefers_curve_over_document_order() {
        // Recipient lists P-256 FIRST, X25519 second. Naive `.first()`
        // selection would encrypt to P-256; the fix honours
        // DEFAULT_CURVE_PREFERENCE (X25519 > P-256), so anoncrypt must select
        // the second-listed X25519 key — proving curve-preference selection,
        // not document order.
        let client = "did:example:anon-mixed-client";
        let cli_p_kid = format!("{client}#key-p256");
        let cli_x_kid = format!("{client}#key-x25519");
        let cli_p = Secret::generate_p256(Some(&cli_p_kid), None).unwrap();
        let cli_x = Secret::generate_x25519(Some(&cli_x_kid), None).unwrap();

        let client_doc = json!({
            "id": client,
            "verificationMethod": [
                ka_vm(&cli_p_kid, client, &cli_p),
                ka_vm(&cli_x_kid, client, &cli_x),
            ],
            // P-256 listed first on purpose — the fix must ignore this order.
            "keyAgreement": [cli_p_kid, cli_x_kid],
        });

        let resolver = example_resolver(&[client_doc]).await;
        let no_secrets: [Secret; 0] = [];
        let secrets = SimpleSecretsResolver::new(&no_secrets).await;

        let msg = anoncrypt_message(client, "regression-anoncrypt-preference");
        let (packed, metadata) = pack_encrypted(&msg, client, None, &resolver, &secrets)
            .await
            .expect("anoncrypt must pack");

        assert_eq!(metadata.to_kids, vec![cli_x_kid.clone()]);
        assert_eq!(jwe_epk_crv(&packed).as_deref(), Some("X25519"));
    }

    #[tokio::test]
    async fn pack_encrypted_authcrypt_reports_unusable_sender_keys() {
        // Sender advertises an X25519 key-agreement key but we hold no secret
        // for it: the error must name what the sender advertised and why it was
        // unusable, rather than a bare "no usable key" string.
        let sender = "did:example:sender-nosecret";
        let snd_x_kid = format!("{sender}#key-1");
        let snd_x = Secret::generate_x25519(Some(&snd_x_kid), None).unwrap();

        let client = "did:example:client-authcrypt";
        let cli_p_kid = format!("{client}#key-p256");
        let cli_p = Secret::generate_p256(Some(&cli_p_kid), None).unwrap();

        let sender_doc = json!({
            "id": sender,
            "verificationMethod": [ka_vm(&snd_x_kid, sender, &snd_x)],
            "keyAgreement": [snd_x_kid],
        });
        let client_doc = json!({
            "id": client,
            "verificationMethod": [ka_vm(&cli_p_kid, client, &cli_p)],
            "keyAgreement": [cli_p_kid],
        });

        let resolver = example_resolver(&[sender_doc, client_doc]).await;
        // No sender secret registered → the advertised key is unusable.
        let no_secrets: [Secret; 0] = [];
        let secrets = SimpleSecretsResolver::new(&no_secrets).await;

        let msg = status_message(sender, client, "regression-unusable-sender");
        let err = pack_encrypted(&msg, client, Some(sender), &resolver, &secrets)
            .await
            .expect_err("a sender with no held secret must fail to authcrypt");

        assert!(
            err.contains("no usable key-agreement key"),
            "expected the no-usable-key error, got: {err}"
        );
        assert!(
            err.contains(&snd_x_kid),
            "error must name the advertised sender kid: {err}"
        );
        assert!(
            err.contains("no secret held"),
            "error must explain why the advertised key was unusable: {err}"
        );
    }

    // ---------------------------------------------------------------------
    // Regression: a sender that rotated its key-agreement key after the
    // mediator cached its DID document was refused ("authcrypt requires the
    // public key of sender ...") until `[did_resolver] cache_ttl` expired.
    // ---------------------------------------------------------------------

    /// A mediator and a sender, both `did:web` served by `web`, the sender
    /// publishing its old key-agreement key. Returns the mediator's secrets,
    /// the sender's old and new key-agreement secrets, and the new kid.
    async fn rotated_sender_setup(
        web: &crate::did_refresh::tests::SwappableWeb,
        mediator: &str,
        sender: &str,
    ) -> (SimpleSecretsResolver, Secret, Secret, String) {
        let med_kid = format!("{mediator}#key-x");
        let med = Secret::generate_x25519(Some(&med_kid), None).unwrap();
        web.set(json!({
            "id": mediator,
            "verificationMethod": [ka_vm(&med_kid, mediator, &med)],
            "keyAgreement": [med_kid],
        }));
        let old_kid = format!("{sender}#key-old");
        let old = Secret::generate_x25519(Some(&old_kid), None).unwrap();
        web.set(json!({
            "id": sender,
            "verificationMethod": [ka_vm(&old_kid, sender, &old)],
            "keyAgreement": [old_kid.clone()],
        }));
        let new_kid = format!("{sender}#key-new");
        let new = Secret::generate_x25519(Some(&new_kid), None).unwrap();
        (SimpleSecretsResolver::new(&[med]).await, old, new, new_kid)
    }

    #[tokio::test]
    async fn unpack_authcrypt_from_sender_with_rotated_key_succeeds_first_time() {
        let web = crate::did_refresh::tests::SwappableWeb::default();
        let mediator = "did:web:mediator.rotation.example";
        let sender = "did:web:sender.rotation.example";
        let (med_secrets, _old, new, new_kid) = rotated_sender_setup(&web, mediator, sender).await;

        // The mediator caches the sender's document before the rotation.
        let mediator_resolver = web.client().await;
        mediator_resolver.resolve(sender).await.unwrap();
        let calls_before = web.calls();

        // The sender rotates and authcrypts with the new key.
        web.set(json!({
            "id": sender,
            "verificationMethod": [ka_vm(&new_kid, sender, &new)],
            "keyAgreement": [new_kid.clone()],
        }));
        let sender_resolver = web.client().await;
        let sender_secrets = SimpleSecretsResolver::new(&[new]).await;
        let msg = status_message(sender, mediator, "rotated-sender");
        let (packed, pack_meta) = pack_encrypted(
            &msg,
            mediator,
            Some(sender),
            &sender_resolver,
            &sender_secrets,
        )
        .await
        .expect("sender packs authcrypt with its new key");
        assert_eq!(pack_meta.from_kid.as_deref(), Some(new_kid.as_str()));
        let sender_calls = web.calls() - calls_before;

        // Outside a scope that opts in for the sender, nothing is re-resolved
        // (fail closed): the cached document lacks the new key.
        assert!(
            unpack(&packed, &mediator_resolver, &med_secrets)
                .await
                .is_err()
        );
        assert_eq!(web.calls() - calls_before - sender_calls, 0);

        let (out, meta) = crate::did_refresh::with_refresh(
            sender,
            unpack(&packed, &mediator_resolver, &med_secrets),
        )
        .await
        .expect("the first unpack after a rotation must succeed");
        assert!(meta.authenticated);
        assert_eq!(meta.encrypted_from_kid.as_deref(), Some(new_kid.as_str()));
        assert_eq!(out.from.as_deref(), Some(sender));
        assert_eq!(
            web.calls() - calls_before - sender_calls,
            1,
            "the mediator re-resolves the sender exactly once"
        );

        // Now cached fresh: the next message needs no resolution.
        let before = web.calls();
        unpack(&packed, &mediator_resolver, &med_secrets)
            .await
            .expect("cached fresh document");
        assert_eq!(web.calls(), before);
    }

    #[tokio::test]
    async fn unpack_authcrypt_bad_tag_does_not_re_resolve() {
        let web = crate::did_refresh::tests::SwappableWeb::default();
        let mediator = "did:web:mediator.badtag.example";
        let sender = "did:web:sender.badtag.example";
        let (med_secrets, old, _new, _new_kid) = rotated_sender_setup(&web, mediator, sender).await;

        // The mediator has the sender's (current) document cached.
        let mediator_resolver = web.client().await;
        mediator_resolver.resolve(sender).await.unwrap();

        let sender_resolver = web.client().await;
        let sender_secrets = SimpleSecretsResolver::new(&[old]).await;
        let msg = status_message(sender, mediator, "bad-tag");
        let (packed, _) = pack_encrypted(
            &msg,
            mediator,
            Some(sender),
            &sender_resolver,
            &sender_secrets,
        )
        .await
        .expect("sender packs authcrypt");

        // Corrupt the tag: the key is present, the envelope is not authentic.
        let mut jwe: serde_json::Value = serde_json::from_str(&packed).unwrap();
        let tag = jwe["tag"].as_str().unwrap().to_string();
        let first = if tag.starts_with('A') { "B" } else { "A" };
        jwe["tag"] = json!(format!("{first}{}", &tag[1..]));
        let tampered = jwe.to_string();

        let before = web.calls();
        assert!(
            crate::did_refresh::with_refresh(
                sender,
                unpack(&tampered, &mediator_resolver, &med_secrets),
            )
            .await
            .is_err(),
            "a corrupted tag must not decrypt"
        );
        assert_eq!(
            web.calls(),
            before,
            "a bad tag never triggers re-resolution"
        );
    }

    // ---------------------------------------------------------------------
    // Regression: `unpack` must resolve the sender's key-agreement key named
    // by the JWE `skid`, not the sender's *first* advertised key. A sender
    // that lists secp256k1 before P-256 and authcrypts on the shared P-256
    // curve previously failed the mediator's decrypt with
    //   "curve mismatch between private and public keys"
    // (ProblemReport `e.p.message.unpack`) because the mediator paired its
    // P-256 secret with the sender's *first* (secp256k1) public key.
    // ---------------------------------------------------------------------
    #[tokio::test]
    async fn unpack_authcrypt_resolves_sender_key_by_skid_not_first() {
        // Mediator offers only P-256 key agreement.
        let mediator = "did:example:medskid";
        let med_p_kid = format!("{mediator}#key-p256");
        let med_p = Secret::generate_p256(Some(&med_p_kid), None).unwrap();

        // Sender advertises secp256k1 FIRST, then P-256 (the shared curve).
        let sender = "did:example:sndskid";
        let snd_k_kid = format!("{sender}#key-secp256k1");
        let snd_p_kid = format!("{sender}#key-p256");
        let snd_k = Secret::generate_secp256k1(Some(&snd_k_kid), None).unwrap();
        let snd_p = Secret::generate_p256(Some(&snd_p_kid), None).unwrap();

        let mediator_doc = json!({
            "id": mediator,
            "verificationMethod": [ka_vm(&med_p_kid, mediator, &med_p)],
            "keyAgreement": [med_p_kid],
        });
        let sender_doc = json!({
            "id": sender,
            "verificationMethod": [
                ka_vm(&snd_k_kid, sender, &snd_k), // secp256k1 first
                ka_vm(&snd_p_kid, sender, &snd_p),
            ],
            "keyAgreement": [snd_k_kid.clone(), snd_p_kid.clone()],
        });

        let resolver = example_resolver(&[mediator_doc, sender_doc]).await;

        // Sender packs authcrypt to the mediator; negotiation picks the shared
        // P-256 curve, so `skid` is the sender's P-256 key (the SECOND one).
        let sender_secrets = SimpleSecretsResolver::new(&[snd_k, snd_p]).await;
        let msg = status_message(sender, mediator, "skid-multicurve");
        let (packed, pack_meta) =
            pack_encrypted(&msg, mediator, Some(sender), &resolver, &sender_secrets)
                .await
                .expect("sender packs authcrypt on the shared P-256 curve");
        assert_eq!(
            pack_meta.from_kid.as_deref(),
            Some(snd_p_kid.as_str()),
            "authcrypt skid must be the sender's P-256 key, not the first secp256k1 key"
        );
        assert_eq!(jwe_epk_crv(&packed).as_deref(), Some("P-256"));

        // Mediator unpacks: it must resolve the sender's P-256 key via skid.
        let mediator_secrets = SimpleSecretsResolver::new(&[med_p]).await;
        let envelope = MetaEnvelope::new(&packed, &resolver)
            .await
            .expect("parse the JWE envelope");
        let (out, unpack_meta) = envelope
            .unpack(&resolver, &mediator_secrets)
            .await
            .expect("mediator must unpack authcrypt from a secp256k1-first sender via skid");

        assert!(unpack_meta.authenticated, "authcrypt must be authenticated");
        assert_eq!(out.from.as_deref(), Some(sender));
    }

    #[test]
    fn describe_layers_renders_the_stack_outermost_first() {
        assert_eq!(describe_layers(&[]), "plaintext");
        assert_eq!(
            describe_layers(&[CryptoLayer::Encrypted(EncLayerKind::Authcrypt)]),
            "authcrypt(plaintext)"
        );
        assert_eq!(
            describe_layers(&[
                CryptoLayer::Encrypted(EncLayerKind::Anoncrypt),
                CryptoLayer::Encrypted(EncLayerKind::Authcrypt),
                CryptoLayer::Sign,
            ]),
            "anoncrypt(authcrypt(sign(plaintext)))",
            "the warning must show the real shape, not a debug dump"
        );
    }

    /// The stacks the mediator can actually build, checked against the taxonomy
    /// so the warning fires on exactly the wrong ones. `authcrypt(authcrypt(..))`
    /// and `authcrypt(anoncrypt(..))` are undefined; the rest are legitimate and
    /// must stay silent.
    #[test]
    fn classification_flags_only_non_conformant_stacks() {
        use CryptoLayer::{Encrypted, Sign};
        use EncLayerKind::{Anoncrypt, Authcrypt};

        for (stack, conformant) in [
            (vec![Encrypted(Authcrypt)], true),
            (vec![Encrypted(Anoncrypt)], true),
            (vec![Encrypted(Authcrypt), Sign], true),
            (vec![Encrypted(Anoncrypt), Sign], true),
            (vec![Encrypted(Anoncrypt), Encrypted(Authcrypt)], true),
            // Undefined combinations the mediator can nonetheless peel.
            (vec![Encrypted(Authcrypt), Encrypted(Authcrypt)], false),
            (vec![Encrypted(Authcrypt), Encrypted(Anoncrypt)], false),
            (vec![Encrypted(Anoncrypt), Encrypted(Anoncrypt)], false),
            (
                vec![Encrypted(Anoncrypt), Encrypted(Authcrypt), Sign],
                false,
            ),
        ] {
            assert_eq!(
                MessageWrappingType::classify(&stack).is_some(),
                conformant,
                "{} classified wrongly",
                describe_layers(&stack)
            );
        }
    }

    /// End-to-end: `authcrypt(authcrypt(plaintext))` is outside the taxonomy, so
    /// it is *reported*, but it must still **unpack successfully** — this change
    /// is observability only. The mediator relays for third-party senders whose
    /// layering it does not control, so rejecting here would drop traffic that
    /// works today.
    #[tokio::test]
    async fn non_conformant_double_authcrypt_is_reported_but_still_accepted() {
        use affinidi_messaging_didcomm::jwe::encrypt::authcrypt as authcrypt_bytes;

        let mediator = "did:example:medwrap";
        let med_kid = format!("{mediator}#key-x25519");
        let med = Secret::generate_x25519(Some(&med_kid), None).unwrap();

        let sender = "did:example:sndwrap";
        let snd_kid = format!("{sender}#key-x25519");
        let snd = Secret::generate_x25519(Some(&snd_kid), None).unwrap();

        let resolver = example_resolver(&[
            json!({
                "id": mediator,
                "verificationMethod": [ka_vm(&med_kid, mediator, &med)],
                "keyAgreement": [med_kid.clone()],
            }),
            json!({
                "id": sender,
                "verificationMethod": [ka_vm(&snd_kid, sender, &snd)],
                "keyAgreement": [snd_kid.clone()],
            }),
        ])
        .await;

        let sender_secrets = SimpleSecretsResolver::new(std::slice::from_ref(&snd)).await;
        let msg = status_message(sender, mediator, "double-authcrypt");

        // Inner authcrypt, then authcrypt the resulting JWE again — a repeated
        // encryption kind, which the taxonomy does not define.
        let (inner, _) = pack_encrypted(&msg, mediator, Some(sender), &resolver, &sender_secrets)
            .await
            .expect("inner authcrypt");

        let snd_priv = PrivateKeyAgreement::from_raw_bytes(
            snd.get_key_type().key_agreement_curve().unwrap(),
            snd.get_private_bytes(),
        )
        .unwrap();
        let med_pub = resolve_did_key_agreement_by_skid(&med_kid, &resolver)
            .await
            .expect("mediator key agreement key");
        let outer = authcrypt_bytes(
            inner.as_bytes(),
            &snd_kid,
            &snd_priv,
            &[(&med_kid, &med_pub)],
        )
        .expect("outer authcrypt over the inner JWE");

        let mediator_secrets = SimpleSecretsResolver::new(&[med]).await;
        let envelope = MetaEnvelope::new(&outer, &resolver)
            .await
            .expect("parse the outer JWE");
        let (out, meta) = envelope
            .unpack(&resolver, &mediator_secrets)
            .await
            .expect("a non-conformant envelope must still unpack — reporting only");

        assert_eq!(out.from.as_deref(), Some(sender));
        assert!(meta.authenticated, "both layers were authcrypt");
    }

    /// An authcrypt JWE whose `skid` and `apu` are written independently, with
    /// the key derivation run over `apu` as the header claims.
    fn authcrypt_with_party_info(
        plaintext: &[u8],
        skid: &str,
        apu: &str,
        sender_private: &PrivateKeyAgreement,
        recipient_kid: &str,
        recipient_public: &PublicKeyAgreement,
    ) -> String {
        use affinidi_crypto::jose::{
            aes_kw, content_encryption, ecdh, key_agreement::EphemeralKeyPair,
        };

        let ephemeral = EphemeralKeyPair::generate(recipient_public.curve());
        let apv = b"apv";
        let protected = protected_b64(&json!({
            "typ": "application/didcomm-encrypted+json",
            "alg": "ECDH-1PU+A256KW",
            "enc": "A256CBC-HS512",
            "skid": skid,
            "apu": BASE64_URL_SAFE_NO_PAD.encode(apu),
            "apv": BASE64_URL_SAFE_NO_PAD.encode(apv),
            "epk": ephemeral.public.to_jwk(),
        }));
        let cek = content_encryption::generate_cek();
        let iv = content_encryption::generate_iv();
        let (ciphertext, tag) =
            content_encryption::encrypt(plaintext, &cek, &iv, protected.as_bytes()).unwrap();
        let kek = ecdh::derive_sender_key_1pu(
            &ephemeral,
            sender_private,
            recipient_public,
            apu.as_bytes(),
            apv,
            &tag,
        )
        .unwrap();
        json!({
            "protected": protected,
            "recipients": [{
                "header": { "kid": recipient_kid },
                "encrypted_key": BASE64_URL_SAFE_NO_PAD.encode(aes_kw::wrap(&kek, &cek).unwrap()),
            }],
            "iv": BASE64_URL_SAFE_NO_PAD.encode(iv),
            "ciphertext": BASE64_URL_SAFE_NO_PAD.encode(ciphertext),
            "tag": BASE64_URL_SAFE_NO_PAD.encode(tag),
        })
        .to_string()
    }

    /// Mallory authcrypts with her own key but writes Alice into `apu` and
    /// `from`. Refused both as the outer envelope and nested inside an
    /// anoncrypt layer; Alice is never reported as the sender.
    #[tokio::test]
    async fn authcrypt_with_apu_naming_another_did_is_rejected() {
        use affinidi_messaging_didcomm::jwe::encrypt::anoncrypt;

        let mediator = "did:example:medforge";
        let med_kid = format!("{mediator}#key-x25519");
        let med = Secret::generate_x25519(Some(&med_kid), None).unwrap();
        let mallory = "did:example:mallory";
        let mal_kid = format!("{mallory}#key-x25519");
        let mal = Secret::generate_x25519(Some(&mal_kid), None).unwrap();
        let alice = "did:example:alice";
        let alice_kid = format!("{alice}#key-x25519");
        let ali = Secret::generate_x25519(Some(&alice_kid), None).unwrap();

        let resolver = example_resolver(&[
            json!({
                "id": mediator,
                "verificationMethod": [ka_vm(&med_kid, mediator, &med)],
                "keyAgreement": [med_kid.clone()],
            }),
            json!({
                "id": mallory,
                "verificationMethod": [ka_vm(&mal_kid, mallory, &mal)],
                "keyAgreement": [mal_kid.clone()],
            }),
            json!({
                "id": alice,
                "verificationMethod": [ka_vm(&alice_kid, alice, &ali)],
                "keyAgreement": [alice_kid.clone()],
            }),
        ])
        .await;
        let med_pub = resolve_did_key_agreement_by_skid(&med_kid, &resolver)
            .await
            .expect("mediator key agreement key");
        let mal_priv =
            PrivateKeyAgreement::from_raw_bytes(Curve::X25519, mal.get_private_bytes()).unwrap();
        let mediator_secrets = SimpleSecretsResolver::new(&[med]).await;

        let msg = serde_json::to_string(&status_message(alice, mediator, "forged")).unwrap();
        let forged = authcrypt_with_party_info(
            msg.as_bytes(),
            &mal_kid,
            &alice_kid,
            &mal_priv,
            &med_kid,
            &med_pub,
        );

        assert!(MetaEnvelope::new(&forged, &resolver).await.is_err());

        let wrapped = anoncrypt(forged.as_bytes(), &[(&med_kid, &med_pub)]).unwrap();
        let envelope = MetaEnvelope::new(&wrapped, &resolver).await.unwrap();
        let err = envelope
            .unpack(&resolver, &mediator_secrets)
            .await
            .unwrap_err();
        assert!(err.contains("apu"), "unexpected error: {err}");
    }

    // ---------------------------------------------------------------------
    // ES256K inner-JWS verification: `verify_inner_jws` must resolve the
    // signer's secp256k1 key from the DID document — both `publicKeyMultibase`
    // (Multikey, compressed SEC1) and `publicKeyJwk` (EC/secp256k1) encodings
    // — and actually verify the signature with it.
    // ---------------------------------------------------------------------

    /// Build an ES256K JWS (General JSON Serialization) over `payload`,
    /// signed with `sk`, with `kid` in the protected header.
    fn build_es256k_jws(payload: &[u8], kid: &str, sk: &k256::ecdsa::SigningKey) -> String {
        use k256::ecdsa::signature::Signer as _;
        let protected = protected_b64(&json!({
            "typ": "application/didcomm-signed+json",
            "alg": "ES256K",
            "kid": kid,
        }));
        let payload_b64 = BASE64_URL_SAFE_NO_PAD.encode(payload);
        let signing_input = format!("{protected}.{payload_b64}");
        let sig: k256::ecdsa::Signature = sk.sign(signing_input.as_bytes());
        let sig_bytes: [u8; 64] = sig.to_bytes().into();
        json!({
            "payload": payload_b64,
            "signatures": [{
                "protected": protected,
                "signature": BASE64_URL_SAFE_NO_PAD.encode(sig_bytes),
            }]
        })
        .to_string()
    }

    #[tokio::test]
    async fn verify_inner_jws_es256k_from_multikey() {
        let signer = "did:example:k256multikey";
        let kid = format!("{signer}#key-1");
        let sk = k256::ecdsa::SigningKey::from_slice(&[0x42u8; 32]).unwrap();
        // Advertise the same key as a Multikey (compressed SEC1) authentication VM.
        let secret = Secret::generate_secp256k1(Some(&kid), Some(&[0x42u8; 32])).unwrap();
        let doc = json!({
            "id": signer,
            "verificationMethod": [{
                "id": &kid,
                "type": "Multikey",
                "controller": signer,
                "publicKeyMultibase": secret.get_public_keymultibase().unwrap(),
            }],
            "authentication": [&kid],
        });
        let resolver = example_resolver(&[doc]).await;

        let payload = br#"{"type":"https://didcomm.org/test/1.0/msg"}"#;
        let jws = build_es256k_jws(payload, &kid, &sk);

        let verified = verify_inner_jws(&jws, "ES256K", signer, &kid, &resolver)
            .await
            .expect("ES256K signer key must resolve from publicKeyMultibase");
        assert_eq!(verified.payload, payload);
        assert_eq!(verified.signer_kid.as_deref(), Some(kid.as_str()));
    }

    #[tokio::test]
    async fn verify_inner_jws_es256k_from_jwk() {
        let signer = "did:example:k256jwk";
        let kid = format!("{signer}#key-1");
        let sk = k256::ecdsa::SigningKey::from_slice(&[0x43u8; 32]).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let doc = json!({
            "id": signer,
            "verificationMethod": [{
                "id": &kid,
                "type": "JsonWebKey2020",
                "controller": signer,
                "publicKeyJwk": {
                    "kty": "EC",
                    "crv": "secp256k1",
                    "x": BASE64_URL_SAFE_NO_PAD.encode(&point.as_bytes()[1..33]),
                    "y": BASE64_URL_SAFE_NO_PAD.encode(&point.as_bytes()[33..65]),
                },
            }],
            "authentication": [&kid],
        });
        let resolver = example_resolver(&[doc]).await;

        let payload = br#"{"type":"https://didcomm.org/test/1.0/msg"}"#;
        let jws = build_es256k_jws(payload, &kid, &sk);

        let verified = verify_inner_jws(&jws, "ES256K", signer, &kid, &resolver)
            .await
            .expect("ES256K signer key must resolve from publicKeyJwk");
        assert_eq!(verified.payload, payload);
    }

    /// A well-formed ES256K JWS signed by a key the DID document does NOT
    /// advertise must fail — the resolved (advertised) key won't verify it.
    #[tokio::test]
    async fn verify_inner_jws_es256k_wrong_key_fails() {
        let signer = "did:example:k256wrong";
        let kid = format!("{signer}#key-1");
        let advertised = Secret::generate_secp256k1(Some(&kid), Some(&[0x44u8; 32])).unwrap();
        let doc = json!({
            "id": signer,
            "verificationMethod": [{
                "id": &kid,
                "type": "Multikey",
                "controller": signer,
                "publicKeyMultibase": advertised.get_public_keymultibase().unwrap(),
            }],
            "authentication": [&kid],
        });
        let resolver = example_resolver(&[doc]).await;

        // Sign with a DIFFERENT key than the document advertises.
        let rogue = k256::ecdsa::SigningKey::from_slice(&[0x45u8; 32]).unwrap();
        let jws = build_es256k_jws(b"{}", &kid, &rogue);

        assert!(
            verify_inner_jws(&jws, "ES256K", signer, &kid, &resolver)
                .await
                .is_err(),
            "signature by an unadvertised key must not verify"
        );
    }

    // ---------------------------------------------------------------------
    // Opt-in hybrid post-quantum DIDComm (ML-KEM-768 or ML-KEM-1024). A party
    // opts in with an ML-KEM key in `keyAgreement` plus the
    // `didcomm/v2;env=pq-hybrid` accept profile; anyone else gets standard
    // DIDComm v2.1.
    // ---------------------------------------------------------------------

    #[cfg(feature = "post-quantum")]
    mod post_quantum {
        use super::*;
        use affinidi_crypto::ml_kem::{MlKemPublicKey, ParameterSet};
        use affinidi_messaging_didcomm::jwe::encrypt::{
            PqRecipient, anoncrypt_pq_for, authcrypt_pq_for,
        };

        struct PqParty {
            did: String,
            x_kid: String,
            /// The strongest ML-KEM key the party publishes.
            pq_kid: String,
            x: Secret,
            pq: Secret,
            /// An ML-KEM-768 key published beside an ML-KEM-1024 `pq`.
            transition: Option<Secret>,
            doc: serde_json::Value,
        }

        impl PqParty {
            fn secrets(&self) -> Vec<Secret> {
                [&self.x, &self.pq]
                    .into_iter()
                    .chain(self.transition.as_ref())
                    .cloned()
                    .collect()
            }
        }

        /// An ML-KEM-768 party. `profile = false` lists the ML-KEM key but
        /// not the accept profile, which is not an opt-in.
        fn pq_party(name: &str, profile: bool) -> PqParty {
            let pq_kid = format!("did:example:{name}#key-pq");
            let pq = Secret::generate_ml_kem_768(Some(&pq_kid), None);
            party_with(name, profile, pq, None)
        }

        /// An ML-KEM-1024 party, as `mediator-setup --key-suite ml-kem-1024`
        /// publishes one: with `transition`, an ML-KEM-768 key listed
        /// *before* the ML-KEM-1024 one.
        fn pq_party_1024(name: &str, transition: bool) -> PqParty {
            let did = format!("did:example:{name}");
            let pq = Secret::generate_ml_kem_1024(Some(&format!("{did}#key-7")), None);
            let transition = transition
                .then(|| Secret::generate_ml_kem_768(Some(&format!("{did}#key-6")), None));
            party_with(name, true, pq, transition)
        }

        fn party_with(
            name: &str,
            profile: bool,
            pq: Secret,
            transition: Option<Secret>,
        ) -> PqParty {
            let did = format!("did:example:{name}");
            let x_kid = format!("{did}#key-1");
            let pq_kid = pq.id.clone();
            let x = Secret::generate_x25519(Some(&x_kid), None).unwrap();
            let accept = if profile {
                json!(["didcomm/v2;env=pq-hybrid", "didcomm/v2"])
            } else {
                json!(["didcomm/v2"])
            };
            let mut vms = vec![ka_vm(&x_kid, &did, &x)];
            let mut ka = vec![x_kid.clone()];
            for key in transition.iter().chain([&pq]) {
                vms.push(ka_vm(&key.id, &did, key));
                ka.push(key.id.clone());
            }
            let doc = json!({
                "id": did,
                "verificationMethod": vms,
                "keyAgreement": ka,
                "service": [{
                    "id": format!("{did}#didcomm"),
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": { "uri": "https://example.com/didcomm", "accept": accept }
                }],
            });
            PqParty {
                did,
                x_kid,
                pq_kid,
                x,
                pq,
                transition,
                doc,
            }
        }

        fn alg(packed: &str) -> String {
            let jwe: serde_json::Value = serde_json::from_str(packed).unwrap();
            let hdr: serde_json::Value = serde_json::from_slice(
                &BASE64_URL_SAFE_NO_PAD
                    .decode(jwe["protected"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            hdr["alg"].as_str().unwrap().to_string()
        }

        fn public(p: &PqParty) -> (PublicKeyAgreement, MlKemPublicKey) {
            let set = ParameterSet::from_key_type(p.pq.get_key_type()).unwrap();
            (
                PublicKeyAgreement::from_raw_bytes(Curve::X25519, p.x.get_public_bytes()).unwrap(),
                MlKemPublicKey::from_bytes(set, p.pq.get_public_bytes()).unwrap(),
            )
        }

        #[tokio::test]
        async fn mediator_packs_hybrid_authcrypt_when_both_documents_opt_in() {
            let mediator = pq_party("mediator", true);
            let client = pq_party("client", true);
            let resolver = example_resolver(&[mediator.doc.clone(), client.doc.clone()]).await;
            let med_secrets =
                SimpleSecretsResolver::new(&[mediator.x.clone(), mediator.pq.clone()]).await;

            let msg = status_message(&mediator.did, &client.did, "pq-authcrypt");
            let (packed, metadata) = pack_encrypted(
                &msg,
                &client.did,
                Some(&mediator.did),
                &resolver,
                &med_secrets,
            )
            .await
            .unwrap();
            assert_eq!(alg(&packed), "ECDH-1PU+MLKEM768+A256KW");
            assert_eq!(metadata.to_kids, vec![client.x_kid.clone()]);

            // The client opens it with its X25519 and ML-KEM-768 secrets.
            let cli_secrets =
                SimpleSecretsResolver::new(&[client.x.clone(), client.pq.clone()]).await;
            let (received, meta) = unpack(&packed, &resolver, &cli_secrets).await.unwrap();
            assert_eq!(received.id, "pq-authcrypt");
            assert!(meta.authenticated);
            assert!(meta.post_quantum);

            // Without its ML-KEM-768 secret it cannot.
            let x_only = SimpleSecretsResolver::new(std::slice::from_ref(&client.x)).await;
            assert!(unpack(&packed, &resolver, &x_only).await.is_err());
        }

        #[tokio::test]
        async fn the_hybrid_plan_answers_as_pack_encrypted_packs() {
            let both = pq_party("both", true);
            let other = pq_party("other", true);
            let listed_only = pq_party("listed-only", false);
            let resolver =
                example_resolver(&[both.doc.clone(), other.doc.clone(), listed_only.doc.clone()])
                    .await;
            assert_eq!(
                authcrypt_hybrid_plan(&other.did, &both.did, &resolver)
                    .await
                    .unwrap(),
                AuthcryptHybridPlan {
                    recipient_opts_in: true,
                    hybrid: true
                }
            );
            // The recipient opts in, the sender does not: classical, which a
            // caller that must not downgrade can see before packing.
            assert_eq!(
                authcrypt_hybrid_plan(&other.did, &listed_only.did, &resolver)
                    .await
                    .unwrap(),
                AuthcryptHybridPlan {
                    recipient_opts_in: true,
                    hybrid: false
                }
            );
            assert_eq!(
                authcrypt_hybrid_plan(&listed_only.did, &both.did, &resolver)
                    .await
                    .unwrap(),
                AuthcryptHybridPlan {
                    recipient_opts_in: false,
                    hybrid: false
                }
            );
        }

        #[tokio::test]
        async fn mediator_stays_classical_unless_the_peer_opts_in() {
            let mediator = pq_party("mediator", true);
            let client = pq_party("client", false);
            let resolver = example_resolver(&[mediator.doc.clone(), client.doc.clone()]).await;
            let med_secrets =
                SimpleSecretsResolver::new(&[mediator.x.clone(), mediator.pq.clone()]).await;
            let cli_secrets =
                SimpleSecretsResolver::new(&[client.x.clone(), client.pq.clone()]).await;

            let msg = status_message(&mediator.did, &client.did, "classical");
            let (packed, _) = pack_encrypted(
                &msg,
                &client.did,
                Some(&mediator.did),
                &resolver,
                &med_secrets,
            )
            .await
            .unwrap();
            assert_eq!(alg(&packed), "ECDH-1PU+A256KW");
            let (packed_anon, _) = pack_encrypted(&msg, &client.did, None, &resolver, &med_secrets)
                .await
                .unwrap();
            assert_eq!(alg(&packed_anon), "ECDH-ES+A256KW");

            let (_, meta) = unpack(&packed, &resolver, &cli_secrets).await.unwrap();
            assert!(!meta.post_quantum);
        }

        /// REST `/inbound` and `/authenticate` store the envelope re-serialised
        /// through `InboundMessage`; it must still open, hybrid or not.
        #[tokio::test]
        async fn envelope_opens_after_rest_inbound_reserialisation() {
            use crate::handlers::message_inbound::InboundMessage;

            for opt_in in [true, false] {
                let mediator = pq_party("mediator", true);
                let client = pq_party("client", opt_in);
                let resolver = example_resolver(&[mediator.doc.clone(), client.doc.clone()]).await;
                let cli_secrets =
                    SimpleSecretsResolver::new(&[client.x.clone(), client.pq.clone()]).await;
                let med_secrets =
                    SimpleSecretsResolver::new(&[mediator.x.clone(), mediator.pq.clone()]).await;

                let msg = status_message(&client.did, &mediator.did, "rest-inbound");
                let (packed, _) = pack_encrypted(
                    &msg,
                    &mediator.did,
                    Some(&client.did),
                    &resolver,
                    &cli_secrets,
                )
                .await
                .unwrap();
                let parsed: InboundMessage = serde_json::from_str(&packed).unwrap();
                let stored = serde_json::to_string(&parsed).unwrap();

                let (received, meta) = unpack(&stored, &resolver, &med_secrets).await.unwrap();
                assert_eq!(received.id, "rest-inbound");
                assert_eq!(meta.post_quantum, opt_in);
            }
        }

        #[tokio::test]
        async fn mediator_opens_nested_hybrid_layers_addressed_to_it() {
            // anoncrypt(authcrypt(plaintext)), both layers hybrid, to the
            // mediator: ML-KEM-768, then ML-KEM-1024.
            for (mediator, client) in [
                (pq_party("mediator", true), pq_party("client", true)),
                (
                    pq_party_1024("mediator", true),
                    pq_party_1024("client", true),
                ),
            ] {
                let resolver = example_resolver(&[mediator.doc.clone(), client.doc.clone()]).await;
                let (mx, mq) = public(&mediator);
                let to_mediator = [PqRecipient {
                    kid: &mediator.x_kid,
                    public: &mx,
                    pq_kid: &mediator.pq_kid,
                    pq_public: &mq,
                }];

                let msg = status_message(&client.did, &mediator.did, "pq-nested");
                let client_x = PrivateKeyAgreement::from_raw_bytes(
                    Curve::X25519,
                    client.x.get_private_bytes(),
                )
                .unwrap();
                let inner = authcrypt_pq_for(
                    &msg.to_json().unwrap(),
                    &client.x_kid,
                    &client_x,
                    &to_mediator,
                )
                .unwrap();
                let outer = anoncrypt_pq_for(inner.as_bytes(), &to_mediator).unwrap();

                let med_secrets = SimpleSecretsResolver::new(&mediator.secrets()).await;
                let (received, meta) = unpack(&outer, &resolver, &med_secrets).await.unwrap();
                assert_eq!(received.id, "pq-nested");
                assert!(meta.authenticated);
                assert!(meta.post_quantum);
                assert_eq!(
                    meta.encrypted_from_kid.as_deref(),
                    Some(client.x_kid.as_str())
                );

                // A classical outer layer around a hybrid inner one is not
                // post-quantum end to end.
                let classical_outer = affinidi_messaging_didcomm::jwe::encrypt::anoncrypt(
                    inner.as_bytes(),
                    &[(mediator.x_kid.as_str(), &mx)],
                )
                .unwrap();
                let (_, meta) = unpack(&classical_outer, &resolver, &med_secrets)
                    .await
                    .unwrap();
                assert!(!meta.post_quantum);
            }
        }

        #[tokio::test]
        async fn a_pq_kid_of_another_did_is_refused() {
            // The envelope is addressed to the mediator's X25519 key but names
            // another identity's ML-KEM key, which the store also holds.
            let mediator = pq_party("mediator", true);
            let other = pq_party("other", true);
            let resolver = example_resolver(&[mediator.doc.clone(), other.doc.clone()]).await;
            let (mx, _) = public(&mediator);
            let (_, oq) = public(&other);
            let packed = anoncrypt_pq_for(
                &status_message(&other.did, &mediator.did, "steer")
                    .to_json()
                    .unwrap(),
                &[PqRecipient {
                    kid: &mediator.x_kid,
                    public: &mx,
                    pq_kid: &other.pq_kid,
                    pq_public: &oq,
                }],
            )
            .unwrap();
            let secrets = SimpleSecretsResolver::new(&[
                mediator.x.clone(),
                mediator.pq.clone(),
                other.pq.clone(),
            ])
            .await;
            let err = unpack(&packed, &resolver, &secrets).await.unwrap_err();
            assert!(err.contains("is not a key of the recipient"), "{err}");
        }

        /// A mediator and a client that both publish ML-KEM-1024 and
        /// ML-KEM-768 use ML-KEM-1024, whatever the document order.
        #[tokio::test]
        async fn mediator_packs_ml_kem_1024_when_both_publish_it() {
            let mediator = pq_party_1024("mediator", true);
            let client = pq_party_1024("client", true);
            let resolver = example_resolver(&[mediator.doc.clone(), client.doc.clone()]).await;
            let med_secrets = SimpleSecretsResolver::new(&mediator.secrets()).await;
            let cli_secrets = SimpleSecretsResolver::new(&client.secrets()).await;

            let msg = status_message(&mediator.did, &client.did, "pq-1024");
            for (from, expected) in [
                (Some(mediator.did.as_str()), "ECDH-1PU+MLKEM1024+A256KW"),
                (None, "ECDH-ES+MLKEM1024+A256KW"),
            ] {
                let (packed, _) = pack_encrypted(&msg, &client.did, from, &resolver, &med_secrets)
                    .await
                    .unwrap();
                assert_eq!(alg(&packed), expected);
                let (received, meta) = unpack(&packed, &resolver, &cli_secrets).await.unwrap();
                assert_eq!(received.id, "pq-1024");
                assert_eq!(meta.authenticated, from.is_some());
                assert!(meta.post_quantum);

                // The ML-KEM-768 secret does not open an ML-KEM-1024 envelope.
                let without_1024 = SimpleSecretsResolver::new(&[
                    client.x.clone(),
                    client.transition.clone().unwrap(),
                ])
                .await;
                assert!(unpack(&packed, &resolver, &without_1024).await.is_err());
            }
        }

        /// An ML-KEM-1024 mediator keeps serving ML-KEM-768 and classical
        /// clients as before.
        #[tokio::test]
        async fn ml_kem_768_and_classical_clients_are_unaffected() {
            let mediator = pq_party_1024("mediator", true);
            let pq768 = pq_party("pq768", true);
            let classical = pq_party("classical", false);
            let resolver = example_resolver(&[
                mediator.doc.clone(),
                pq768.doc.clone(),
                classical.doc.clone(),
            ])
            .await;
            let med_secrets = SimpleSecretsResolver::new(&mediator.secrets()).await;

            for (client, expected, post_quantum) in [
                (&pq768, "ECDH-1PU+MLKEM768+A256KW", true),
                (&classical, "ECDH-1PU+A256KW", false),
            ] {
                // Mediator to client.
                let msg = status_message(&mediator.did, &client.did, "to-client");
                let (packed, _) = pack_encrypted(
                    &msg,
                    &client.did,
                    Some(&mediator.did),
                    &resolver,
                    &med_secrets,
                )
                .await
                .unwrap();
                assert_eq!(alg(&packed), expected);
                let cli_secrets = SimpleSecretsResolver::new(&client.secrets()).await;
                let (_, meta) = unpack(&packed, &resolver, &cli_secrets).await.unwrap();
                assert_eq!(meta.post_quantum, post_quantum);

                // Client to mediator: the client picks the mediator's
                // ML-KEM-768 key (or X25519 alone) and the mediator opens it.
                let msg = status_message(&client.did, &mediator.did, "to-mediator");
                let (packed, _) = pack_encrypted(
                    &msg,
                    &mediator.did,
                    Some(&client.did),
                    &resolver,
                    &cli_secrets,
                )
                .await
                .unwrap();
                let (received, meta) = unpack(&packed, &resolver, &med_secrets).await.unwrap();
                assert_eq!(received.id, "to-mediator");
                assert!(meta.authenticated);
                assert_eq!(meta.post_quantum, post_quantum);
            }
        }

        /// A client on ML-KEM-768 only, sending to an ML-KEM-1024 mediator,
        /// reaches it through the mediator's ML-KEM-768 key.
        #[tokio::test]
        async fn mediator_opens_ml_kem_768_addressed_to_its_transition_key() {
            let mediator = pq_party_1024("mediator", true);
            let resolver = example_resolver(std::slice::from_ref(&mediator.doc)).await;
            let transition = mediator.transition.as_ref().unwrap();
            let mx =
                PublicKeyAgreement::from_raw_bytes(Curve::X25519, mediator.x.get_public_bytes())
                    .unwrap();
            let mq = affinidi_crypto::ml_kem::MlKem768PublicKey::from_bytes(
                transition.get_public_bytes(),
            )
            .unwrap();
            let packed = anoncrypt_pq_for(
                &status_message("did:example:anon", &mediator.did, "via-768")
                    .to_json()
                    .unwrap(),
                &[PqRecipient {
                    kid: &mediator.x_kid,
                    public: &mx,
                    pq_kid: &transition.id,
                    pq_public: &mq,
                }],
            )
            .unwrap();
            assert_eq!(alg(&packed), "ECDH-ES+MLKEM768+A256KW");
            let med_secrets = SimpleSecretsResolver::new(&mediator.secrets()).await;
            let (received, meta) = unpack(&packed, &resolver, &med_secrets).await.unwrap();
            assert_eq!(received.id, "via-768");
            assert!(meta.post_quantum);
        }

        /// DID-auth sends one ML-KEM-1024 authcrypt layer to a mediator that
        /// publishes it; `/authenticate` opens it through `MetaEnvelope` and
        /// requires it to be authenticated and encrypted.
        #[tokio::test]
        async fn authenticate_opens_a_single_ml_kem_1024_authcrypt_layer() {
            let (mediator, client) = (
                pq_party_1024("mediator", true),
                pq_party_1024("client", true),
            );
            let resolver = example_resolver(&[mediator.doc.clone(), client.doc.clone()]).await;
            let (mx, mq) = public(&mediator);
            let client_x =
                PrivateKeyAgreement::from_raw_bytes(Curve::X25519, client.x.get_private_bytes())
                    .unwrap();
            let packed = authcrypt_pq_for(
                &status_message(&client.did, &mediator.did, "auth-1024")
                    .to_json()
                    .unwrap(),
                &client.x_kid,
                &client_x,
                &[PqRecipient {
                    kid: &mediator.x_kid,
                    public: &mx,
                    pq_kid: &mediator.pq_kid,
                    pq_public: &mq,
                }],
            )
            .unwrap();
            assert_eq!(alg(&packed), "ECDH-1PU+MLKEM1024+A256KW");

            let envelope = MetaEnvelope::new(&packed, &resolver).await.unwrap();
            let med_secrets = SimpleSecretsResolver::new(&mediator.secrets()).await;
            let (received, meta) = envelope.unpack(&resolver, &med_secrets).await.unwrap();
            assert_eq!(received.id, "auth-1024");
            assert!(meta.authenticated && meta.encrypted && meta.post_quantum);
            assert_eq!(envelope.from_did.as_deref(), Some(client.did.as_str()));
        }

        /// Alice sends Bob an ML-KEM-1024 authcrypt message through the
        /// mediator: the forward to the mediator is ML-KEM-1024 anoncrypt,
        /// and the inner envelope reaches Bob with its `pq_kid` and `ek`.
        #[tokio::test]
        async fn ml_kem_1024_forward_between_two_clients() {
            use affinidi_messaging_didcomm::message::{Attachment, Message};

            let mediator = pq_party_1024("mediator", true);
            let alice = pq_party_1024("alice", true);
            let bob = pq_party_1024("bob", true);
            let resolver =
                example_resolver(&[mediator.doc.clone(), alice.doc.clone(), bob.doc.clone()]).await;
            let alice_secrets = SimpleSecretsResolver::new(&alice.secrets()).await;

            let msg = status_message(&alice.did, &bob.did, "alice-to-bob");
            let (inner, _) =
                pack_encrypted(&msg, &bob.did, Some(&alice.did), &resolver, &alice_secrets)
                    .await
                    .unwrap();
            assert_eq!(alg(&inner), "ECDH-1PU+MLKEM1024+A256KW");

            let forward = Message::build(
                "fwd-1".to_string(),
                "https://didcomm.org/routing/2.0/forward".to_string(),
                json!({ "next": bob.did }),
            )
            .attachment(Attachment::base64(BASE64_URL_SAFE_NO_PAD.encode(&inner)).finalize())
            .finalize();
            let (outer, _) =
                pack_encrypted(&forward, &mediator.did, None, &resolver, &alice_secrets)
                    .await
                    .unwrap();
            assert_eq!(alg(&outer), "ECDH-ES+MLKEM1024+A256KW");

            // The mediator opens the forward and relays the attachment as-is.
            let med_secrets = SimpleSecretsResolver::new(&mediator.secrets()).await;
            let (received, meta) = unpack(&outer, &resolver, &med_secrets).await.unwrap();
            assert!(meta.post_quantum);
            let attachment = serde_json::to_value(&received.attachments.unwrap()[0]).unwrap();
            let relayed = BASE64_URL_SAFE_NO_PAD
                .decode(attachment["data"]["base64"].as_str().unwrap())
                .unwrap();
            assert_eq!(relayed, inner.as_bytes());

            let jwe: serde_json::Value = serde_json::from_slice(&relayed).unwrap();
            let header = &jwe["recipients"][0]["header"];
            assert_eq!(header["pq_kid"], json!(bob.pq_kid));
            assert!(header["ek"].is_string());

            let bob_secrets = SimpleSecretsResolver::new(&bob.secrets()).await;
            let (delivered, meta) = unpack(
                std::str::from_utf8(&relayed).unwrap(),
                &resolver,
                &bob_secrets,
            )
            .await
            .unwrap();
            assert_eq!(delivered.id, "alice-to-bob");
            assert!(meta.authenticated);
            assert!(meta.post_quantum);
            assert_eq!(
                meta.encrypted_from_kid.as_deref(),
                Some(alice.x_kid.as_str())
            );
        }

        /// A post-quantum client identity as pnm mints one: a `did:peer:2`
        /// with an Ed25519 `V` key, an X25519 `E` key, an ML-KEM-1024 `E` key
        /// and a DIDComm service accepting `didcomm/v2;env=pq-hybrid`. It
        /// resolves through the mediator's own resolver config on default
        /// `[did_resolver]` settings (affinidi-did-common 0.6.7 carries the
        /// KEM key; affinidi-did-resolver-cache-sdk 0.11.4 leaves it out of
        /// the 1000-byte DID size guard), its resolved service keeps the
        /// pq-hybrid accept, and the mediator packs it hybrid authcrypt that
        /// the client opens.
        #[tokio::test]
        async fn an_ml_kem_1024_did_peer_2_client_resolves_on_defaults_and_gets_hybrid() {
            use crate::common::config::did_resolver_cache_config;
            use affinidi_did_common::{
                DID, PeerCreateKey, PeerKeyPurpose, PeerService, PeerServiceEndpoint,
                PeerServiceEndpointShort, key_negotiation::PQ_HYBRID_PROFILE,
                one_or_many::OneOrMany,
            };
            use affinidi_messaging_mediator_config::settings::DidResolverSettings;

            let ed = Secret::generate_ed25519(None, Some(&[0x11; 32]));
            let mut x = Secret::generate_x25519(None, Some(&[0x22; 32])).unwrap();
            let mut kem = Secret::generate_ml_kem_1024(None, Some(&[0x33; 64]));
            let kem_multikey = affinidi_encoding::encode_multikey(
                affinidi_encoding::ML_KEM_1024_PUB,
                kem.get_public_bytes(),
            );
            let service = PeerService {
                type_: "dm".into(),
                endpoint: PeerServiceEndpoint::Short(OneOrMany::One(PeerServiceEndpointShort {
                    uri: "https://example.com/didcomm".into(),
                    a: vec![PQ_HYBRID_PROFILE.into(), "didcomm/v2".into()],
                    r: vec![],
                })),
                id: None,
            };
            let (did, _) = DID::generate_peer(
                &[
                    PeerCreateKey::from_multibase(
                        PeerKeyPurpose::Verification,
                        ed.get_public_keymultibase().unwrap(),
                    ),
                    PeerCreateKey::from_multibase(
                        PeerKeyPurpose::Encryption,
                        x.get_public_keymultibase().unwrap(),
                    ),
                    PeerCreateKey::from_multibase(PeerKeyPurpose::Encryption, kem_multikey),
                ],
                Some(&[service]),
            )
            .unwrap();
            let did = did.to_string();
            assert!(did.len() > 1000, "{}", did.len());
            x.id = format!("{did}#key-2");
            kem.id = format!("{did}#key-3");

            let mediator = pq_party_1024("mediator", false);
            let mut resolver =
                DIDCacheClient::new(did_resolver_cache_config(&DidResolverSettings::default()))
                    .await
                    .expect("the mediator's default resolver");
            resolver
                .add_example_did(&mediator.doc.to_string())
                .expect("register example DID");

            // Resolves on defaults; the ML-KEM-1024 key is in keyAgreement.
            let resolved = resolver
                .resolve(&did)
                .await
                .unwrap_or_else(|e| panic!("the did:peer:2 resolves: {e}"));
            let ka: Vec<&str> = resolved.doc.find_key_agreement(None);
            assert_eq!(ka, [x.id.as_str(), kem.id.as_str()]);

            // The resolved service keeps the pq-hybrid accept profile.
            let service = serde_json::to_value(&resolved.doc.service).unwrap();
            assert_eq!(service[0]["type"], json!(["DIDCommMessaging"]));
            assert!(
                service[0]["serviceEndpoint"]["accept"]
                    .as_array()
                    .is_some_and(|a| a.contains(&json!(PQ_HYBRID_PROFILE))),
                "{service}"
            );

            // So the mediator sees the opt-in and packs hybrid.
            assert_eq!(
                authcrypt_hybrid_plan(&did, &mediator.did, &resolver)
                    .await
                    .unwrap(),
                AuthcryptHybridPlan {
                    recipient_opts_in: true,
                    hybrid: true
                }
            );
            let med_secrets = SimpleSecretsResolver::new(&mediator.secrets()).await;
            let msg = status_message(&mediator.did, &did, "pq-did-peer");
            let (packed, metadata) =
                pack_encrypted(&msg, &did, Some(&mediator.did), &resolver, &med_secrets)
                    .await
                    .unwrap();
            assert_eq!(alg(&packed), "ECDH-1PU+MLKEM1024+A256KW");
            assert_eq!(metadata.to_kids, vec![x.id.clone()]);

            let cli_secrets = SimpleSecretsResolver::new(&[x.clone(), kem.clone()]).await;
            let (received, meta) = unpack(&packed, &resolver, &cli_secrets).await.unwrap();
            assert_eq!(received.id, "pq-did-peer");
            assert!(meta.authenticated);
            assert!(meta.post_quantum);

            // Without its ML-KEM-1024 secret the client cannot open it.
            let x_only = SimpleSecretsResolver::new(std::slice::from_ref(&x)).await;
            assert!(unpack(&packed, &resolver, &x_only).await.is_err());
        }
    }

    // ---------------------------------------------------------------------
    // ML-DSA (FIPS 204) signed DIDComm messages from a client DID: the
    // parameter set is the resolved key's, never the JWS header's
    // (RFC 9964 `alg`s ML-DSA-44 / -65 / -87).
    // ---------------------------------------------------------------------

    #[cfg(feature = "post-quantum")]
    mod ml_dsa_jws {
        use super::*;
        use affinidi_messaging_didcomm::jws::sign::sign_ml_dsa;

        const PAYLOAD: &[u8] = br#"{"id":"1","type":"https://didcomm.org/test/1.0/msg","body":{}}"#;

        /// A client's ML-DSA key pair, from a fixed seed.
        struct Signer {
            set: MlDsaParameterSet,
            seed: [u8; 32],
            public: Vec<u8>,
        }

        fn signer(set: MlDsaParameterSet, seed_byte: u8) -> Signer {
            let seed = [seed_byte; 32];
            let public = set.generate(Some(&seed)).public_bytes.clone();
            assert_eq!(public.len(), set.public_key_len());
            Signer { set, seed, public }
        }

        /// A `did:example` document whose one authentication key is `vm`.
        fn doc_with(did: &str, vm: serde_json::Value) -> serde_json::Value {
            let kid = vm["id"].as_str().unwrap().to_string();
            json!({
                "id": did,
                "verificationMethod": [vm],
                "authentication": [kid],
            })
        }

        /// The key as a Multikey verification method (`0x1210`-`0x1212`).
        fn multikey_vm(kid: &str, did: &str, s: &Signer) -> serde_json::Value {
            json!({
                "id": kid,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase":
                    affinidi_encoding::encode_multikey(s.set.public_codec(), &s.public),
            })
        }

        /// The key as an RFC 9964 AKP JWK verification method.
        fn akp_vm(kid: &str, did: &str, s: &Signer) -> serde_json::Value {
            let jwk = affinidi_crypto::ml_dsa::public_jwk(s.set, &s.public).unwrap();
            json!({
                "id": kid,
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": serde_json::to_value(&jwk).unwrap(),
            })
        }

        /// A JWS over `payload` whose protected header names `alg`, signed by
        /// `s` whatever `alg` says, so a header that lies can be built.
        fn jws_with_alg(payload: &[u8], kid: &str, alg: &str, s: &Signer) -> String {
            let protected = protected_b64(&json!({
                "typ": "application/didcomm-signed+json",
                "alg": alg,
                "kid": kid,
            }));
            let payload_b64 = BASE64_URL_SAFE_NO_PAD.encode(payload);
            let signing_input = format!("{protected}.{payload_b64}");
            let signature = s.set.sign(&s.seed, signing_input.as_bytes()).unwrap();
            json!({
                "payload": payload_b64,
                "signatures": [{
                    "protected": protected,
                    "signature": BASE64_URL_SAFE_NO_PAD.encode(signature),
                }]
            })
            .to_string()
        }

        fn sets() -> [(MlDsaParameterSet, u8); 3] {
            [
                (MlDsaParameterSet::MlDsa44, 0x44),
                (MlDsaParameterSet::MlDsa65, 0x65),
                (MlDsaParameterSet::MlDsa87, 0x87),
            ]
        }

        #[tokio::test]
        async fn each_parameter_set_verifies_from_a_multikey() {
            for (set, seed) in sets() {
                let s = signer(set, seed);
                let did = format!("did:example:mldsa-multikey-{seed:x}");
                let kid = format!("{did}#key-1");
                let resolver =
                    example_resolver(&[doc_with(&did, multikey_vm(&kid, &did, &s))]).await;
                let jws = sign_ml_dsa(PAYLOAD, &kid, set, &s.seed).unwrap();

                let verified = verify_inner_jws(&jws, set.alg(), &did, &kid, &resolver)
                    .await
                    .unwrap_or_else(|e| panic!("{set}: {e}"));
                assert_eq!(verified.payload, PAYLOAD);
                assert_eq!(verified.signer_kid.as_deref(), Some(kid.as_str()));
            }
        }

        #[tokio::test]
        async fn each_parameter_set_verifies_from_an_akp_jwk() {
            for (set, seed) in sets() {
                let s = signer(set, seed);
                let did = format!("did:example:mldsa-akp-{seed:x}");
                let kid = format!("{did}#key-1");
                let resolver = example_resolver(&[doc_with(&did, akp_vm(&kid, &did, &s))]).await;
                let jws = sign_ml_dsa(PAYLOAD, &kid, set, &s.seed).unwrap();

                let verified = verify_inner_jws(&jws, set.alg(), &did, &kid, &resolver)
                    .await
                    .unwrap_or_else(|e| panic!("{set}: {e}"));
                assert_eq!(verified.payload, PAYLOAD);
            }
        }

        /// The header names another parameter set than the key's, or a
        /// classical `alg`: refused, though the signature itself is the key's.
        #[tokio::test]
        async fn a_header_alg_other_than_the_keys_parameter_set_is_refused() {
            let s = signer(MlDsaParameterSet::MlDsa65, 0x65);
            let did = "did:example:mldsa-mismatch";
            let kid = format!("{did}#key-1");
            let resolver = example_resolver(&[doc_with(did, multikey_vm(&kid, did, &s))]).await;

            for alg in ["ML-DSA-44", "ML-DSA-87", "EdDSA", "ES256"] {
                let jws = jws_with_alg(PAYLOAD, &kid, alg, &s);
                let err = verify_inner_jws(&jws, alg, did, &kid, &resolver)
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("alg {alg} on an ML-DSA-65 key must be refused"));
                assert!(err.contains("ML-DSA-65"), "{alg}: {err}");
            }
        }

        /// An ML-DSA `alg` against a classical key is refused rather than
        /// verified under some other key.
        #[tokio::test]
        async fn an_ml_dsa_alg_on_an_ed25519_key_is_refused() {
            let did = "did:example:ed25519-signer";
            let kid = format!("{did}#key-1");
            let ed = Secret::generate_ed25519(Some(&kid), Some(&[0x11u8; 32]));
            let resolver = example_resolver(&[doc_with(
                did,
                json!({
                    "id": &kid,
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": ed.get_public_keymultibase().unwrap(),
                }),
            )])
            .await;
            let s = signer(MlDsaParameterSet::MlDsa65, 0x66);
            let jws = sign_ml_dsa(PAYLOAD, &kid, s.set, &s.seed).unwrap();

            let err = verify_inner_jws(&jws, "ML-DSA-65", did, &kid, &resolver)
                .await
                .err()
                .expect("must be refused");
            assert!(err.contains("not an ML-DSA key"), "{err}");
        }

        #[tokio::test]
        async fn a_tampered_message_is_refused() {
            for (set, seed) in sets() {
                let s = signer(set, seed);
                let did = format!("did:example:mldsa-tamper-{seed:x}");
                let kid = format!("{did}#key-1");
                let resolver =
                    example_resolver(&[doc_with(&did, multikey_vm(&kid, &did, &s))]).await;
                let jws = sign_ml_dsa(PAYLOAD, &kid, set, &s.seed).unwrap();

                // Another payload under the original signature.
                let mut value: serde_json::Value = serde_json::from_str(&jws).unwrap();
                value["payload"] =
                    json!(BASE64_URL_SAFE_NO_PAD.encode(
                        br#"{"id":"2","type":"https://didcomm.org/test/1.0/msg","body":{}}"#
                    ));
                let err = verify_inner_jws(&value.to_string(), set.alg(), &did, &kid, &resolver)
                    .await
                    .err()
                    .expect("must be refused");
                assert!(err.contains(&set.to_string()), "{set}: {err}");

                // One flipped bit in the signature.
                let mut value: serde_json::Value = serde_json::from_str(&jws).unwrap();
                let mut sig = BASE64_URL_SAFE_NO_PAD
                    .decode(value["signatures"][0]["signature"].as_str().unwrap())
                    .unwrap();
                sig[10] ^= 0x01;
                value["signatures"][0]["signature"] = json!(BASE64_URL_SAFE_NO_PAD.encode(sig));
                assert!(
                    verify_inner_jws(&value.to_string(), set.alg(), &did, &kid, &resolver)
                        .await
                        .is_err(),
                    "{set}: a flipped signature bit must not verify"
                );
            }
        }

        /// A key the DID document does not list cannot sign for it.
        #[tokio::test]
        async fn a_signature_by_another_key_is_refused() {
            let listed = signer(MlDsaParameterSet::MlDsa87, 0x87);
            let rogue = signer(MlDsaParameterSet::MlDsa87, 0x88);
            let did = "did:example:mldsa-rogue";
            let kid = format!("{did}#key-1");
            let resolver =
                example_resolver(&[doc_with(did, multikey_vm(&kid, did, &listed))]).await;
            let jws = sign_ml_dsa(PAYLOAD, &kid, rogue.set, &rogue.seed).unwrap();

            assert!(
                verify_inner_jws(&jws, "ML-DSA-87", did, &kid, &resolver)
                    .await
                    .is_err()
            );
        }

        /// `alg: none` is refused, with no signature and with one, and before
        /// the signer's DID is resolved (the resolver here knows no DID).
        #[tokio::test]
        async fn alg_none_is_refused() {
            let s = signer(MlDsaParameterSet::MlDsa65, 0x65);
            let did = "did:example:unknown";
            let kid = format!("{did}#key-1");
            let resolver = example_resolver(&[]).await;
            let signed = jws_with_alg(PAYLOAD, &kid, "none", &s);
            let mut unsigned: serde_json::Value = serde_json::from_str(&signed).unwrap();
            unsigned["signatures"][0]["signature"] = json!("");

            for jws in [signed, unsigned.to_string()] {
                let err = verify_inner_jws(&jws, "none", did, &kid, &resolver)
                    .await
                    .err()
                    .expect("must be refused");
                assert!(err.contains("Unsupported JWS signature algorithm"), "{err}");
            }
        }

        /// The whole top-level path: `unpack` reads the signer and `alg` from
        /// the JWS, resolves the key and reports the verified signer.
        #[tokio::test]
        async fn unpack_verifies_a_top_level_ml_dsa_jws() {
            let s = signer(MlDsaParameterSet::MlDsa87, 0x87);
            let did = "did:example:mldsa-unpack";
            let kid = format!("{did}#key-1");
            let resolver = example_resolver(&[doc_with(did, akp_vm(&kid, did, &s))]).await;
            let payload = json!({
                "id": "mldsa-1",
                "type": "https://didcomm.org/test/1.0/msg",
                "from": did,
                "body": {},
            })
            .to_string();
            let jws = sign_ml_dsa(payload.as_bytes(), &kid, s.set, &s.seed).unwrap();
            let secrets = SimpleSecretsResolver::new(&[]).await;

            let (msg, meta) = unpack(&jws, &resolver, &secrets).await.unwrap();
            assert_eq!(msg.id, "mldsa-1");
            assert!(meta.non_repudiation);
            assert_eq!(meta.sign_from.as_deref(), Some(kid.as_str()));

            let lying = jws_with_alg(payload.as_bytes(), &kid, "ML-DSA-65", &s);
            assert!(unpack(&lying, &resolver, &secrets).await.is_err());
        }

        /// A DID document listing an ML-DSA-87 key both ways, beside a
        /// classical one, resolves and each key is read correctly.
        #[tokio::test]
        async fn a_large_key_did_document_resolves() {
            let s = signer(MlDsaParameterSet::MlDsa87, 0x87);
            let did = "did:example:mldsa-large";
            let ed = Secret::generate_ed25519(Some("did:example:mldsa-large#ed"), Some(&[1u8; 32]));
            let doc = json!({
                "id": did,
                "verificationMethod": [
                    multikey_vm(&format!("{did}#mk"), did, &s),
                    akp_vm(&format!("{did}#jwk"), did, &s),
                    {
                        "id": format!("{did}#ed"),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": ed.get_public_keymultibase().unwrap(),
                    },
                ],
                "authentication": [format!("{did}#mk"), format!("{did}#jwk"), format!("{did}#ed")],
            });
            assert!(doc.to_string().len() > 6000);
            let resolver = example_resolver(&[doc]).await;

            for fragment in ["mk", "jwk"] {
                let kid = format!("{did}#{fragment}");
                let vm = resolve_authentication_vm(did, Some(&kid), &resolver)
                    .await
                    .unwrap();
                assert_eq!(
                    ml_dsa_verification_key(&vm),
                    Some((MlDsaParameterSet::MlDsa87, s.public.clone())),
                    "{fragment}"
                );
            }
            let vm = resolve_authentication_vm(did, Some(&format!("{did}#ed")), &resolver)
                .await
                .unwrap();
            assert!(ml_dsa_verification_key(&vm).is_none());
            assert!(ed25519_verification_key(&vm).is_some());
        }

        /// A resolver cache with no network and no `did:example` documents:
        /// what it resolves, it resolves from the DID itself.
        async fn local_resolver() -> DIDCacheClient {
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("local DID cache client")
        }

        /// A `did:key` holding an ML-DSA key (1761 to 3468 characters) resolves
        /// under the default 1000-byte `max_did_size_in_bytes`, and a message
        /// it signed verifies, through `verify_inner_jws` and the whole `unpack`
        /// path. Needs the resolver cache's `ml-dsa` feature.
        #[tokio::test]
        async fn an_ml_dsa_did_key_signer_resolves_and_verifies() {
            let resolver = local_resolver().await;
            let secrets = SimpleSecretsResolver::new(&[]).await;
            for (set, seed) in sets() {
                let s = signer(set, seed);
                // did:key:u…#vm, the did:key form for ML-DSA
                // (w3c-ccg/did-key-spec#78).
                let did = affinidi_encoding::did_key::encode(s.set.public_codec(), &s.public);
                assert!(did.len() > 1000, "{set}: {}", did.len());
                let kid = affinidi_encoding::did_key::vm_id(&did).unwrap();
                assert!(kid.ends_with("#vm"), "{set}: {kid}");

                let jws = sign_ml_dsa(PAYLOAD, &kid, set, &s.seed).unwrap();
                let verified = verify_inner_jws(&jws, set.alg(), &did, &kid, &resolver)
                    .await
                    .unwrap_or_else(|e| panic!("{set}: {e}"));
                assert_eq!(verified.payload, PAYLOAD);
                assert_eq!(verified.signer_kid.as_deref(), Some(kid.as_str()));

                let payload = json!({
                    "id": format!("mldsa-did-key-{seed:x}"),
                    "type": "https://didcomm.org/test/1.0/msg",
                    "from": did,
                    "body": {},
                })
                .to_string();
                let jws = sign_ml_dsa(payload.as_bytes(), &kid, set, &s.seed).unwrap();
                let (msg, meta) = unpack(&jws, &resolver, &secrets)
                    .await
                    .unwrap_or_else(|e| panic!("{set}: {e}"));
                assert_eq!(msg.from.as_deref(), Some(did.as_str()));
                assert!(meta.non_repudiation);
                assert_eq!(meta.sign_from.as_deref(), Some(kid.as_str()));

                // Another key of the same parameter set, signing as this DID.
                let rogue = signer(set, seed.wrapping_add(1));
                let forged = sign_ml_dsa(PAYLOAD, &kid, set, &rogue.seed).unwrap();
                assert!(
                    verify_inner_jws(&forged, set.alg(), &did, &kid, &resolver)
                        .await
                        .is_err(),
                    "{set}"
                );
            }
        }

        /// A `did:peer:2` whose signing (`V`) key is ML-DSA, beside an X25519
        /// key-agreement key, resolves and its signature verifies.
        #[tokio::test]
        async fn an_ml_dsa_did_peer_2_signer_resolves_and_verifies() {
            let resolver = local_resolver().await;
            let s = signer(MlDsaParameterSet::MlDsa65, 0x65);
            let multikey = affinidi_encoding::encode_multikey(s.set.public_codec(), &s.public);
            let did =
                format!("did:peer:2.V{multikey}.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc");
            let kid = format!("{did}#key-1");

            let jws = sign_ml_dsa(PAYLOAD, &kid, s.set, &s.seed).unwrap();
            let verified = verify_inner_jws(&jws, s.set.alg(), &did, &kid, &resolver)
                .await
                .unwrap();
            assert_eq!(verified.payload, PAYLOAD);
            assert_eq!(verified.signer_kid.as_deref(), Some(kid.as_str()));
        }

        /// A `did:peer:2` carrying two ML-DSA keys is refused as oversized by
        /// the resolver's size guard, before it is parsed or resolved, and a
        /// message it signed does not verify. The resolver cache leaves one
        /// ML-DSA key per DID uncounted (affinidi-did-resolver-cache-sdk
        /// 0.10.4); 0.10.3 left up to `max_did_parts` uncounted, so anyone
        /// could mint distinct DIDs of eleven unchecked 2592-byte keys and
        /// cost the mediator decoding and cache memory before any signature
        /// was checked.
        #[tokio::test]
        async fn a_did_peer_2_with_two_ml_dsa_keys_is_refused_before_resolution() {
            let resolver = local_resolver().await;
            let s = signer(MlDsaParameterSet::MlDsa87, 0x87);
            let multikey = affinidi_encoding::encode_multikey(s.set.public_codec(), &s.public);
            let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
            let did = format!("did:peer:2.V{multikey}.V{multikey}.E{x25519}");
            let kid = format!("{did}#key-1");

            let err = resolver.resolve(&did).await.unwrap_err().to_string();
            assert!(err.contains("exceeds the limit"), "{err}");

            let jws = sign_ml_dsa(PAYLOAD, &kid, s.set, &s.seed).unwrap();
            assert!(
                verify_inner_jws(&jws, s.set.alg(), &did, &kid, &resolver)
                    .await
                    .is_err()
            );

            // Refused by the size guard, not by parsing: the same shape with
            // keys no parse would accept is refused the same way.
            let junk = format!("z{}", "0".repeat(multikey.len() - 1));
            let err = resolver
                .resolve(&format!("did:peer:2.V{junk}.V{junk}.E{x25519}"))
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("exceeds the limit"), "{err}");

            // Nothing was cached.
            let cache = resolver.get_cache();
            cache.run_pending_tasks().await;
            assert_eq!(cache.entry_count(), 0);
        }

        /// An ML-DSA-87 signed message, its signer's kid as long as a `did:key`
        /// holding the key would make it, is well inside the default 1 MiB
        /// `message_size`, and nested in an encrypted envelope too (about 23
        /// KiB and 30 KiB).
        #[test]
        fn an_ml_dsa_87_signed_message_fits_the_default_message_size() {
            let s = signer(MlDsaParameterSet::MlDsa87, 0x87);
            let multikey = affinidi_encoding::encode_multikey(s.set.public_codec(), &s.public);
            let kid = format!("did:key:{multikey}#{multikey}");
            let jws = sign_ml_dsa(PAYLOAD, &kid, s.set, &s.seed).unwrap();
            // Base64url of the JWS again, as an encrypted envelope would carry it.
            let nested = BASE64_URL_SAFE_NO_PAD.encode(&jws).len();
            assert!(jws.len() < 24 * 1024, "{}", jws.len());
            assert!(nested < 32 * 1024, "{nested}");
            assert!(nested < affinidi_messaging_mediator_config::defaults::limits::MESSAGE_SIZE);
        }
    }
}
