//! Generate a self-hosted `did:webvh` DID for the mediator.
//!
//! Renders the canonical `didcomm-mediator` template (shipped in the
//! `vta_sdk::did_templates` built-ins) with the mediator's keys + URL,
//! then hands the resulting document to `didwebvh_rs::create::create_did`.
//! The template is the same one the VTA renders server-side, so the DID
//! document shape is identical whether the mediator is self-hosted or
//! VTA-managed.
//!
//! Operators who want a different shape can fork the built-in via
//! `pnm did-templates init didcomm-mediator > custom.json`, edit, and
//! upload under the same name — the VTA's resolution order (context →
//! global → built-in) picks the override up automatically. This local
//! generator is the self-hosted sibling: it always uses the built-in, but
//! the produced shape matches what a VTA with the built-in would produce.

use std::sync::Arc;

use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::{
    DIDWebVHState, Multibase,
    create::{CreateDIDConfig, add_scid_also_known_as, create_did},
    log_entry::LogEntry,
    parameters::Parameters,
    url::WebVHURL,
    witness::Witnesses,
};
use serde_json::json;
#[cfg(feature = "vta")]
use vta_sdk::did_templates::{TemplateVars, load_embedded};

use crate::cli::KeySuite;

/// The longest resolution validity period (`ttl`) a log presented as did:scid
/// may state, in seconds. VTI-KEY-165 requires a bounded one; 24 hours is the
/// most a verifier may rely on a resolved document for a key-role decision
/// (VTI-KEY-134), so a longer one only invites first-contact replay
/// (VTI-KEY-162).
pub const MAX_SCID_TTL_SECS: u32 = 86_400;

/// How a generated did:webvh log is presented (VTI-KEY-165, VTI-KEY-166).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebvhIdentity {
    /// Present the identity as the log's `did:scid:vh:1` DID rather than its
    /// did:webvh DID. The log is the same either way.
    pub present_as_scid: bool,
    /// List the `did:scid:vh:1:<scid>?src=…` DID URL in the first log entry's
    /// `alsoKnownAs`. Required when `present_as_scid`.
    pub scid_also_known_as: bool,
    /// The log's witnesses from its first version: `did:key` DIDs (or bare
    /// multibase keys) of nodes the operator does not control. Required when
    /// `present_as_scid` (VTI-KEY-165).
    pub witnesses: Vec<String>,
    /// How many of `witnesses` must approve each version. `0` when unset.
    pub witness_threshold: u32,
    /// The log's resolution validity period (`ttl`), in seconds. Required, and
    /// at most [`MAX_SCID_TTL_SECS`], when `present_as_scid`.
    pub ttl: Option<u32>,
}

impl Default for WebvhIdentity {
    /// did:webvh, with the did:scid alias listed.
    fn default() -> Self {
        Self {
            present_as_scid: false,
            scid_also_known_as: true,
            witnesses: Vec::new(),
            witness_threshold: 0,
            ttl: None,
        }
    }
}

impl WebvhIdentity {
    /// Refuse an identity this generator must not create.
    ///
    /// VTI-KEY-165: a node MUST NOT create or present an identity in the
    /// did:scid form unless its log is witnessed from its first version and
    /// states a bounded resolution validity period. Without a witness the
    /// `src` locator lets anyone holding a leaked update key serve a fork,
    /// and without a `ttl` a stranger can be handed a stale snapshot from an
    /// abandoned host indefinitely.
    pub fn check(&self) -> anyhow::Result<()> {
        if self.present_as_scid && !self.scid_also_known_as {
            anyhow::bail!(
                "a mediator presented as did:scid must list its did:scid alias in alsoKnownAs"
            );
        }
        if self.present_as_scid {
            if self.witnesses.is_empty() {
                anyhow::bail!(
                    "a mediator presented as did:scid needs a witnessed log (VTI-KEY-165): \
                     name at least one witness the operator does not control \
                     (--webvh-witness did:key:..., recipe identity.witnesses) and a \
                     threshold (--webvh-witness-threshold, identity.witness_threshold)"
                );
            }
            match self.ttl {
                None => anyhow::bail!(
                    "a mediator presented as did:scid needs a bounded resolution validity \
                     period (VTI-KEY-165): set --webvh-ttl (recipe identity.ttl) to at most \
                     {MAX_SCID_TTL_SECS} seconds"
                ),
                Some(0) => anyhow::bail!("the did:webvh ttl must be at least 1 second"),
                Some(ttl) if ttl > MAX_SCID_TTL_SECS => anyhow::bail!(
                    "a did:scid identity's ttl must be at most {MAX_SCID_TTL_SECS} seconds \
                     (got {ttl})"
                ),
                Some(_) => {}
            }
        }
        if self.witnesses.is_empty() {
            if self.witness_threshold != 0 {
                anyhow::bail!("a witness threshold was set but no witnesses were named");
            }
        } else {
            self.witness_parameter()?;
        }
        Ok(())
    }

    /// The log's `witness` parameter, or `None` when no witness is named.
    fn witness_parameter(&self) -> anyhow::Result<Option<Witnesses>> {
        if self.witnesses.is_empty() {
            return Ok(None);
        }
        for id in &self.witnesses {
            let key = id.strip_prefix("did:key:").unwrap_or(id);
            let well_formed = key.len() > 1
                && (key.starts_with('z') || key.starts_with('u'))
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if !well_formed {
                anyhow::bail!("witness '{id}' is not a did:key DID or a multibase key");
            }
        }
        if self.witness_threshold == 0 {
            anyhow::bail!(
                "witnesses were named without a threshold: set how many must approve \
                 each version (--webvh-witness-threshold, identity.witness_threshold)"
            );
        }
        let witnesses = Witnesses::builder()
            .threshold(self.witness_threshold)
            .witnesses(self.witnesses.iter().map(|w| Multibase::new(w.clone())))
            .build()
            .map_err(|e| anyhow::anyhow!("invalid witness configuration: {e}"))?;
        Ok(Some(witnesses))
    }
}

pub struct DidWebvhResult {
    /// The mediator's DID as presented: the did:webvh DID, or — presenting as
    /// did:scid — the `did:scid:vh:1:<scid>?src=…` DID URL, which carries the
    /// locator a peer needs on first contact.
    pub did: String,
    /// Private keys the mediator needs at runtime — Ed25519 signing, X25519
    /// key-agreement, plus any opt-in extra-suite keys (e.g. P-256 signing +
    /// P-256 key-agreement when `p256` is requested).
    pub secrets: Vec<Secret>,
    /// The DID document log entry in JSONL form, ready for the operator to
    /// host at the webvh URL.
    pub did_doc: String,
    /// The keys that control the log: without them the DID can never be
    /// updated, rotated or moved. Stored in the secret backend under
    /// [`crate::consts::WEBVH_UPDATE_KEYS`], apart from the operating keys.
    pub update_keys: WebvhUpdateKeys,
}

/// The two keys that control a locally generated did:webvh log.
///
/// - `update_key` is the log's current `updateKeys` entry.
/// - `next_key` is the pre-rotation key: the first log entry commits to its
///   hash (`nextKeyHashes`), so the next update must be signed by it and
///   must commit to a fresh next key in turn.
///
/// Both carry a `did:key:<pk>#<pk>` id, the verification-method shape
/// `didwebvh-rs` signs log entries with. Serialised as-is into the secret
/// backend entry.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WebvhUpdateKeys {
    pub update_key: Secret,
    pub next_key: Secret,
}

/// An Ed25519 key with the `did:key:<pk>#<pk>` id a log-entry signer needs.
pub(crate) fn webvh_signing_key(label: &str) -> anyhow::Result<Secret> {
    let mut key = Secret::generate_ed25519(None, None);
    let public = key
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to get {label} public key: {e}"))?;
    key.id = format!("did:key:{public}#{public}");
    Ok(key)
}

/// Generate a did:webvh DID for the mediator.
///
/// `address` is the host-only base URL (`https://mediator.example.com`)
/// — it gets encoded into the DID identifier and is what webvh resolvers
/// use to locate `/.well-known/did.jsonl`. Strip any HTTP path before
/// passing it in; otherwise the DID becomes
/// `did:webvh:<scid>:host:foo:bar` and resolves at `/foo/bar/did.jsonl`
/// instead of `/.well-known/did.jsonl`.
///
/// `service_url` is what gets fed to the template's `URL` variable and
/// becomes the service-endpoint base in the rendered DID document.
/// Should be the mediator's full public URL including any HTTP API
/// prefix (`https://mediator.example.com/mediator/v1`) so clients
/// resolving the DID hit the actual mediator routes.
/// The opt-in P-256 verification methods (`#key-2` signing, `#key-3` key
/// agreement), with `{DID}` sentinels.
struct P256Methods {
    signing: serde_json::Value,
    key_agreement: serde_json::Value,
}

/// Render the mediator's DID document from vta-sdk's built-in
/// `didcomm-mediator` template — the one a VTA renders server-side.
#[cfg(feature = "vta")]
fn render_mediator_document(
    service_url: &str,
    signing_mb: &str,
    ka_mb: &str,
    p256: Option<P256Methods>,
) -> anyhow::Result<serde_json::Value> {
    let template = load_embedded("didcomm-mediator")
        .map_err(|e| anyhow::anyhow!("Failed to load mediator template: {e}"))?;
    let mut vars = TemplateVars::new();
    vars.insert_string("URL", service_url);
    vars.insert_string("SIGNING_KEY_MB", signing_mb);
    vars.insert_string("KA_KEY_MB", ka_mb);
    if let Some(p256) = p256 {
        vars.insert("VM_P256_SIGNING", p256.signing);
        vars.insert("VM_P256_KA", p256.key_agreement);
        vars.insert_string("AUTH_P256", "{DID}#key-2");
        vars.insert_string("ASSERTION_P256", "{DID}#key-2");
        vars.insert_string("KEYAGREEMENT_P256", "{DID}#key-3");
    }
    // `{DID}` is a sentinel — we declare it as "provided" so the renderer
    // doesn't flag it as unresolved; `didwebvh-rs` substitutes the actual
    // DID string after SCID computation.
    vars.insert_string("DID", "{DID}");
    template
        .render(&vars)
        .map_err(|e| anyhow::anyhow!("Failed to render mediator template: {e}"))
}

/// Build the mediator's DID document without vta-sdk.
///
/// A build without the `vta` feature has no vta-sdk (and with it no built-in
/// `didcomm-mediator` template), so this produces the document that
/// template renders with the same inputs: `#key-0` signing, `#key-1` key
/// agreement, optional P-256 `#key-2` / `#key-3`, a `DIDCommMessaging`
/// service on `URL` and on the derived WebSocket URL, and the `#auth`
/// service. No `#tsp` service — the caller adds or strips it.
#[cfg(not(feature = "vta"))]
fn render_mediator_document(
    service_url: &str,
    signing_mb: &str,
    ka_mb: &str,
    p256: Option<P256Methods>,
) -> anyhow::Result<serde_json::Value> {
    // The template's WS_URL convention: swap the scheme and append `/ws`.
    let ws_url = if let Some(rest) = service_url.strip_prefix("https://") {
        format!("wss://{}/ws", rest.trim_end_matches('/'))
    } else if let Some(rest) = service_url.strip_prefix("http://") {
        format!("ws://{}/ws", rest.trim_end_matches('/'))
    } else {
        anyhow::bail!(
            "Failed to render mediator template: missing required variables: WS_URL \
             (the service URL `{service_url}` is not http(s))"
        );
    };

    let mut verification_method = vec![
        json!({
            "id": "{DID}#key-0",
            "type": "Multikey",
            "controller": "{DID}",
            "publicKeyMultibase": signing_mb,
        }),
        json!({
            "id": "{DID}#key-1",
            "type": "Multikey",
            "controller": "{DID}",
            "publicKeyMultibase": ka_mb,
        }),
    ];
    let mut authentication = vec![json!("{DID}#key-0")];
    let mut assertion_method = vec![json!("{DID}#key-0")];
    let mut key_agreement = vec![json!("{DID}#key-1")];
    if let Some(p256) = p256 {
        verification_method.push(p256.signing);
        verification_method.push(p256.key_agreement);
        authentication.push(json!("{DID}#key-2"));
        assertion_method.push(json!("{DID}#key-2"));
        key_agreement.push(json!("{DID}#key-3"));
    }

    Ok(json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1",
            "https://didcomm.org/messaging/v2"
        ],
        "id": "{DID}",
        "verificationMethod": verification_method,
        "authentication": authentication,
        "assertionMethod": assertion_method,
        "keyAgreement": key_agreement,
        "service": [
            {
                "id": "{DID}#service",
                "type": ["DIDCommMessaging"],
                "serviceEndpoint": [
                    {
                        "accept": ["didcomm/v2"],
                        "routingKeys": [],
                        "uri": service_url
                    },
                    {
                        "accept": ["didcomm/v2"],
                        "routingKeys": [],
                        "uri": ws_url
                    }
                ]
            },
            {
                "id": "{DID}#auth",
                "type": ["Authentication"],
                "serviceEndpoint": format!("{service_url}/authenticate")
            }
        ]
    }))
}

#[cfg(test)]
pub async fn generate_did_webvh(
    address: &str,
    service_url: &str,
    key_suites: &[KeySuite],
    tsp_enabled: bool,
) -> anyhow::Result<DidWebvhResult> {
    generate_did_webvh_as(
        address,
        service_url,
        key_suites,
        tsp_enabled,
        WebvhIdentity::default(),
    )
    .await
}

/// Generate a did:webvh DID for the mediator, presenting the identity as
/// `identity` says.
///
/// Presenting as did:scid, the runtime secrets are keyed under the bare
/// `did:scid:vh:1:<scid>` DID — the ids its own document lists (VTI-KEY-161) —
/// and the result's `did` is its DID URL with `src`.
pub async fn generate_did_webvh_as(
    address: &str,
    service_url: &str,
    key_suites: &[KeySuite],
    tsp_enabled: bool,
    identity: WebvhIdentity,
) -> anyhow::Result<DidWebvhResult> {
    identity.check()?;
    let witness = identity.witness_parameter()?;
    let address = if address.starts_with("http://") || address.starts_with("https://") {
        address.to_string()
    } else {
        format!("https://{address}")
    };

    // ── Mediator keys ──────────────────────────────────────────────
    // Ed25519 signing (maps to the template's `#key-0`), X25519 derived
    // from the same seed for key agreement (maps to `#key-1`).
    let mut signing = Secret::generate_ed25519(None, None);
    let mut key_agreement = signing
        .to_x25519()
        .map_err(|e| anyhow::anyhow!("Failed to derive X25519 from Ed25519: {e}"))?;
    let signing_mb = signing
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to get Ed25519 public key: {e}"))?;
    let ka_mb = key_agreement
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to get X25519 public key: {e}"))?;

    // ── Opt-in extra key suites ────────────────────────────────────
    // Each requested suite contributes a signing key (`#key-2`) + a
    // key-agreement key (`#key-3`) advertised through the template's
    // optional P-256 slots. When no suite
    // is requested the slots stay pruned, so the default document is
    // byte-identical to before.
    let include_p256 = key_suites.contains(&KeySuite::P256);
    let mut p256_signing = if include_p256 {
        Some(
            Secret::generate_p256(None, None)
                .map_err(|e| anyhow::anyhow!("Failed to generate P-256 signing key: {e}"))?,
        )
    } else {
        None
    };
    let mut p256_key_agreement = if include_p256 {
        Some(
            Secret::generate_p256(None, None)
                .map_err(|e| anyhow::anyhow!("Failed to generate P-256 key-agreement key: {e}"))?,
        )
    } else {
        None
    };

    // secp256k1 suite: a signing key (`#key-4`) + a key-agreement key
    // (`#key-5`), injected into the rendered document after templating (the
    // embedded template has no secp256k1 slots, so we append them directly,
    // mirroring the TSP-service injection). Numbered above the P-256 slots so
    // the two suites never collide.
    let include_secp256k1 = key_suites.contains(&KeySuite::Secp256k1);
    let mut secp256k1_signing = if include_secp256k1 {
        Some(
            Secret::generate_secp256k1(None, None)
                .map_err(|e| anyhow::anyhow!("Failed to generate secp256k1 signing key: {e}"))?,
        )
    } else {
        None
    };
    let mut secp256k1_key_agreement =
        if include_secp256k1 {
            Some(Secret::generate_secp256k1(None, None).map_err(|e| {
                anyhow::anyhow!("Failed to generate secp256k1 key-agreement key: {e}")
            })?)
        } else {
            None
        };

    // ML-KEM key-agreement keys, injected after templating like secp256k1;
    // they have no signing half. `ml-kem-1024` publishes ML-KEM-768 too, for
    // senders that support only that parameter set.
    let want_ml_kem_1024 = key_suites.contains(&KeySuite::MlKem1024);
    let mut ml_kem: Vec<(&str, Secret)> = Vec::new();
    if want_ml_kem_1024 || key_suites.contains(&KeySuite::MlKem768) {
        ml_kem.push((ML_KEM_768_FRAGMENT, Secret::generate_ml_kem_768(None, None)));
    }
    if want_ml_kem_1024 {
        ml_kem.push((
            ML_KEM_1024_FRAGMENT,
            Secret::generate_ml_kem_1024(None, None),
        ));
    }

    // ── Render the DID document ────────────────────────────────────
    // Opt-in P-256 verification methods. The objects keep the `{DID}`
    // sentinel — didwebvh-rs resolves it across the whole document after SCID
    // computation. When no P-256 suite is requested the slots stay pruned.
    let p256_methods = match (p256_signing.as_ref(), p256_key_agreement.as_ref()) {
        (Some(p256_sign), Some(p256_ka)) => {
            let p256_sign_mb = p256_sign
                .get_public_keymultibase()
                .map_err(|e| anyhow::anyhow!("Failed to get P-256 signing public key: {e}"))?;
            let p256_ka_mb = p256_ka.get_public_keymultibase().map_err(|e| {
                anyhow::anyhow!("Failed to get P-256 key-agreement public key: {e}")
            })?;
            Some(P256Methods {
                signing: json!({
                    "id": "{DID}#key-2",
                    "type": "Multikey",
                    "controller": "{DID}",
                    "publicKeyMultibase": p256_sign_mb,
                }),
                key_agreement: json!({
                    "id": "{DID}#key-3",
                    "type": "Multikey",
                    "controller": "{DID}",
                    "publicKeyMultibase": p256_ka_mb,
                }),
            })
        }
        _ => None,
    };
    // Service endpoints land on the operator's full URL (host + api prefix).
    // The DID identifier itself comes from `address` via `CreateDIDConfig`
    // below, so the two are correctly decoupled — clients resolving the
    // DID look up `/.well-known/did.jsonl` then dial the service URLs
    // they find inside.
    let mut did_document =
        render_mediator_document(service_url, &signing_mb, &ka_mb, p256_methods)?;

    // ── TSP service, matched to the operator's choice ───────────────
    // did:webvh binds the document to the DID (SCID), so the mediator runtime
    // cannot mutate it the way it does for did:web — the `TSPTransport` service
    // must be settled here, before `create_did` computes the SCID.
    //
    // The shipped `didcomm-mediator` template advertises a `#tsp` service
    // *unconditionally*, so we normalise both ways: ensure it's present when
    // TSP is enabled (a no-op with the current template; a safety net for a
    // forked template that lacks it), and strip it when TSP is off so a
    // DIDComm-only mediator doesn't mislead peers into routing TSP it can't
    // handle. The `{DID}#tsp` id keeps the template's sentinel; `didwebvh-rs`
    // resolves it across the whole document after SCID computation.
    if tsp_enabled {
        augment_webvh_doc_with_tsp_service(&mut did_document)?;
    } else {
        strip_tsp_service(&mut did_document);
    }

    // Inject secp256k1 verification methods (post-render; see key generation
    // above). Uses `{DID}` sentinels so `create_did` resolves them alongside
    // the templated methods after SCID computation.
    if let (Some(k1_sign), Some(k1_ka)) =
        (secp256k1_signing.as_ref(), secp256k1_key_agreement.as_ref())
    {
        let k1_sign_mb = k1_sign
            .get_public_keymultibase()
            .map_err(|e| anyhow::anyhow!("Failed to get secp256k1 signing public key: {e}"))?;
        let k1_ka_mb = k1_ka.get_public_keymultibase().map_err(|e| {
            anyhow::anyhow!("Failed to get secp256k1 key-agreement public key: {e}")
        })?;
        inject_secp256k1_vms(&mut did_document, &k1_sign_mb, &k1_ka_mb)?;
    }
    if !ml_kem.is_empty() {
        let published = ml_kem
            .iter()
            .map(|(fragment, key)| {
                key.get_public_keymultibase()
                    .map(|mb| (*fragment, mb))
                    .map_err(|e| anyhow::anyhow!("Failed to get ML-KEM public key: {e}"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        opt_in_to_pq_hybrid(&mut did_document, "{DID}", &published)?;
    }

    // ── Authorization + pre-rotation ───────────────────────────────
    // Both keys are returned to the caller and stored: they are the only
    // way to update, rotate or move the DID later.
    let auth_key = webvh_signing_key("authorization")?;
    let auth_pubkey = auth_key
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to get authorization public key: {e}"))?;

    let next_auth_key = webvh_signing_key("next authorization")?;
    // Pre-rotation commits to the *hash* of the next key's multibase — what
    // the resolver checks the next entry's signer against.
    let next_auth_hash = next_auth_key
        .get_public_keymultibase_hash()
        .map_err(|e| anyhow::anyhow!("Failed to hash the next authorization key: {e}"))?;

    let parameters = Parameters {
        update_keys: Some(Arc::new(vec![auth_pubkey.into()])),
        portable: Some(true),
        next_key_hashes: Some(Arc::new(vec![next_auth_hash.into()])),
        witness: witness.map(Arc::new),
        ttl: identity.ttl,
        ..Default::default()
    };

    let (webvh_did, log_entry) = if parameters.witness.is_some() {
        create_witnessed_first_entry(
            &address,
            &auth_key,
            did_document,
            &parameters,
            identity.scid_also_known_as,
        )
        .await?
    } else {
        let config = CreateDIDConfig::builder()
            .address(address)
            .authorization_key(auth_key.clone())
            .did_document(did_document)
            .parameters(parameters)
            .also_known_as_scid(identity.scid_also_known_as)
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build webvh config: {e}"))?;
        let result = create_did(config)
            .await
            .map_err(|e| anyhow::anyhow!("Failed to create did:webvh: {e}"))?;
        (result.did().to_string(), result.log_entry().clone())
    };

    let scid_url = didwebvh_rs::DIDWebVHState::convert_webvh_id_to_scid_id(&webvh_did);
    // The DID the runtime secrets are keyed under: the one whose document
    // lists these keys.
    let final_did = if identity.present_as_scid {
        affinidi_did_common::scid::strip_scid_src(&scid_url).into_owned()
    } else {
        webvh_did.clone()
    };
    let presented_did = if identity.present_as_scid {
        scid_url
    } else {
        webvh_did.clone()
    };

    // Align runtime secret IDs with the resolved DID. `#key-0` is the
    // signing slot, `#key-1` is the key-agreement slot — matches the
    // built-in template.
    signing.id = format!("{final_did}#key-0");
    key_agreement.id = format!("{final_did}#key-1");

    // Opt-in P-256 keys occupy `#key-2` (signing / assertion) and `#key-3`
    // (key agreement), matching the slots advertised in the rendered DID
    // document above.
    let mut secrets = vec![signing, key_agreement];
    if let Some(mut p256_sign) = p256_signing.take() {
        p256_sign.id = format!("{final_did}#key-2");
        secrets.push(p256_sign);
    }
    if let Some(mut p256_ka) = p256_key_agreement.take() {
        p256_ka.id = format!("{final_did}#key-3");
        secrets.push(p256_ka);
    }

    // secp256k1 runtime secrets occupy `#key-4` (signing / assertion) and
    // `#key-5` (key agreement), matching the injected verification methods.
    if let Some(mut k1_sign) = secp256k1_signing.take() {
        k1_sign.id = format!("{final_did}#key-4");
        secrets.push(k1_sign);
    }
    if let Some(mut k1_ka) = secp256k1_key_agreement.take() {
        k1_ka.id = format!("{final_did}#key-5");
        secrets.push(k1_ka);
    }
    for (fragment, mut key) in ml_kem {
        key.id = format!("{final_did}#{fragment}");
        secrets.push(key);
    }

    let did_doc = serde_json::to_string(&log_entry)?;

    Ok(DidWebvhResult {
        did: presented_did,
        secrets,
        did_doc,
        update_keys: WebvhUpdateKeys {
            update_key: auth_key,
            next_key: next_auth_key,
        },
    })
}

/// Create the first entry of a witnessed log, without its witness proofs.
///
/// `create_did` signs each witness's proof itself and so needs every witness's
/// secret; a witness the operator holds the key of would defeat VTI-KEY-165,
/// which requires a threshold met only by witnesses the update-key holder
/// does not control. This builds the same entry as `create_did`, leaving the
/// approvals (`did-witness.json`) to be collected from the witnesses before
/// the log is published.
async fn create_witnessed_first_entry(
    address: &str,
    auth_key: &Secret,
    mut did_document: serde_json::Value,
    parameters: &Parameters,
    also_known_as_scid: bool,
) -> anyhow::Result<(String, LogEntry)> {
    let url = url::Url::parse(address)
        .map_err(|e| anyhow::anyhow!("Invalid did:webvh address ({address}): {e}"))?;
    let webvh_did = WebVHURL::parse_url(&url)
        .map_err(|e| anyhow::anyhow!("Invalid did:webvh address ({address}): {e}"))?
        .to_string();
    if also_known_as_scid {
        add_scid_also_known_as(&mut did_document, &webvh_did)
            .map_err(|e| anyhow::anyhow!("Failed to list the did:scid alias: {e}"))?;
    }
    replace_did_sentinel(&mut did_document, &webvh_did);

    let mut state = DIDWebVHState::default();
    let entry = state
        .create_log_entry(None, &did_document, parameters, auth_key)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to create did:webvh: {e}"))?;
    entry
        .log_entry
        .verify_log_entry(None, None)
        .map_err(|e| anyhow::anyhow!("The created did:webvh log entry does not verify: {e}"))?;
    let did = entry
        .get_state()
        .get("id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("The created did:webvh log entry has no DID"))?
        .to_string();
    Ok((did, entry.log_entry.clone()))
}

/// Replace every `{DID}` in the document's strings with `did`, as `create_did`
/// does before it computes the SCID.
fn replace_did_sentinel(value: &mut serde_json::Value, did: &str) {
    match value {
        serde_json::Value::String(s) if s.contains("{DID}") => *s = s.replace("{DID}", did),
        serde_json::Value::Array(items) => {
            items.iter_mut().for_each(|v| replace_did_sentinel(v, did))
        }
        serde_json::Value::Object(map) => {
            map.values_mut().for_each(|v| replace_did_sentinel(v, did))
        }
        _ => {}
    }
}

/// The did:webvh DID of a generated log (`did.jsonl` content): the `state.id`
/// of its last entry. `None` when it has none.
pub fn log_webvh_did(log: &str) -> Option<String> {
    let entry: serde_json::Value = serde_json::from_str(log.lines().last()?).ok()?;
    entry
        .get("state")?
        .get("id")?
        .as_str()
        .filter(|id| id.starts_with("did:webvh:"))
        .map(str::to_string)
}

/// Inject secp256k1 signing (`#key-4`) and key-agreement (`#key-5`)
/// verification methods into a rendered (pre-SCID) mediator DID document.
///
/// The embedded template has no secp256k1 slots, so — as with the TSP service
/// — the methods are appended directly. Ids keep the `{DID}` sentinel so
/// `create_did` resolves them across the document after SCID computation. The
/// signing key joins `authentication`/`assertionMethod`; the key-agreement key
/// joins `keyAgreement`.
fn inject_secp256k1_vms(
    did_document: &mut serde_json::Value,
    signing_mb: &str,
    key_agreement_mb: &str,
) -> anyhow::Result<()> {
    use serde_json::json;

    let vms = doc_array(did_document, "verificationMethod")?;
    vms.push(json!({
        "id": "{DID}#key-4",
        "type": "Multikey",
        "controller": "{DID}",
        "publicKeyMultibase": signing_mb,
    }));
    vms.push(json!({
        "id": "{DID}#key-5",
        "type": "Multikey",
        "controller": "{DID}",
        "publicKeyMultibase": key_agreement_mb,
    }));

    for (field, kid) in [
        ("authentication", "{DID}#key-4"),
        ("assertionMethod", "{DID}#key-4"),
        ("keyAgreement", "{DID}#key-5"),
    ] {
        doc_array(did_document, field)?.push(json!(kid));
    }

    Ok(())
}

/// The array `field` of a rendered DID document.
fn doc_array<'a>(
    did_document: &'a mut serde_json::Value,
    field: &str,
) -> anyhow::Result<&'a mut Vec<serde_json::Value>> {
    did_document
        .get_mut(field)
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("Rendered DID document has no `{field}` array"))
}

/// Whether a service's `type` (a string or an array of strings) is `want`.
fn service_type_is(svc: &serde_json::Value, want: &str) -> bool {
    use serde_json::Value;
    svc.get("type").is_some_and(|t| match t {
        Value::String(s) => s == want,
        Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(want)),
        _ => false,
    })
}

/// Fragment of the ML-KEM-768 key-agreement key in a generated document.
pub const ML_KEM_768_FRAGMENT: &str = "key-6";
/// Fragment of the ML-KEM-1024 key-agreement key in a generated document.
pub const ML_KEM_1024_FRAGMENT: &str = "key-7";

/// The `accept` profile that, beside an ML-KEM key in `keyAgreement`, opts a
/// DID in to hybrid post-quantum DIDComm. The key's codec picks the
/// parameter set.
pub const PQ_HYBRID_PROFILE: &str = "didcomm/v2;env=pq-hybrid";

/// Opt a mediator DID document in to hybrid post-quantum DIDComm: each
/// `(fragment, publicKeyMultibase)` ML-KEM key under `keyAgreement` as
/// `{did}#{fragment}`, and the `didcomm/v2;env=pq-hybrid` profile added to
/// every `DIDCommMessaging` endpoint's `accept` (once). Senders need both to
/// use the hybrid envelope. `did` is the `{DID}` sentinel before SCID
/// computation, or the DID itself when updating a published document.
pub(crate) fn opt_in_to_pq_hybrid(
    did_document: &mut serde_json::Value,
    did: &str,
    keys: &[(&str, String)],
) -> anyhow::Result<()> {
    use serde_json::{Value, json};

    for (fragment, key_agreement_mb) in keys {
        let id = format!("{did}#{fragment}");
        let vms = doc_array(did_document, "verificationMethod")?;
        if vms.iter().any(|vm| vm["id"] == id.as_str()) {
            anyhow::bail!("DID document already has a verification method {id}");
        }
        vms.push(json!({
            "id": id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": key_agreement_mb,
        }));
        doc_array(did_document, "keyAgreement")?.push(json!(id));
    }

    let accepts: Vec<&mut Vec<Value>> = doc_array(did_document, "service")?
        .iter_mut()
        .filter(|svc| service_type_is(svc, "DIDCommMessaging"))
        .filter_map(|svc| svc.get_mut("serviceEndpoint"))
        .flat_map(|ep| match ep {
            Value::Array(endpoints) => endpoints.iter_mut().collect::<Vec<_>>(),
            endpoint => vec![endpoint],
        })
        .filter_map(|endpoint| endpoint.get_mut("accept").and_then(Value::as_array_mut))
        .collect();
    // No `accept` to extend would leave the key advertised but never used.
    if accepts.is_empty() {
        anyhow::bail!("DID document has no DIDCommMessaging endpoint with an `accept` list");
    }
    for accept in accepts {
        if !accept.iter().any(|a| a == PQ_HYBRID_PROFILE) {
            accept.push(json!(PQ_HYBRID_PROFILE));
        }
    }
    Ok(())
}

/// Inject a `TSPTransport` service into a rendered (pre-SCID) mediator DID
/// document so did:webvh peers can discover the mediator's TSP endpoint.
///
/// TSP and DIDComm share the mediator's `/inbound`, so the TSP endpoint
/// mirrors the first `DIDCommMessaging` service endpoint URI — matching the
/// runtime's did:web behaviour (`augment_did_web_doc_with_tsp_service`). The
/// service id keeps the `{DID}` sentinel (`{DID}#tsp`) so `create_did`
/// resolves it alongside every other self-reference once the SCID is known.
///
/// Idempotent: if a `TSPTransport` service is already present the document is
/// left unchanged. Errors only if the document has no `service` array or no
/// DIDComm endpoint to mirror (a mediator template without one is a bug).
fn augment_webvh_doc_with_tsp_service(did_document: &mut serde_json::Value) -> anyhow::Result<()> {
    use serde_json::Value;

    let services = doc_array(did_document, "service")?;

    // Already advertised (e.g. a forked template) — leave it be.
    if services
        .iter()
        .any(|svc| service_type_is(svc, "TSPTransport"))
    {
        return Ok(());
    }

    // Mirror the first DIDCommMessaging endpoint URI. The template renders
    // `serviceEndpoint` as an array of `{uri, accept, routingKeys}` objects,
    // but tolerate the object / bare-string shapes a forked template might use.
    let uri = services
        .iter()
        .find(|svc| service_type_is(svc, "DIDCommMessaging"))
        .and_then(|svc| svc.get("serviceEndpoint"))
        .and_then(|ep| match ep {
            Value::Array(arr) => arr.first().and_then(|e| e.get("uri")),
            Value::Object(_) => ep.get("uri"),
            _ => Some(ep),
        })
        .and_then(Value::as_str)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Rendered DID document has no DIDCommMessaging endpoint to mirror for TSP"
            )
        })?
        .to_string();

    services.push(serde_json::json!({
        "id": "{DID}#tsp",
        "type": ["TSPTransport"],
        "serviceEndpoint": uri,
    }));

    Ok(())
}

/// Remove any `TSPTransport` service from a rendered (pre-SCID) DID document.
///
/// The shipped `didcomm-mediator` template advertises a `#tsp` service
/// unconditionally; when the operator did **not** enable TSP we drop it so a
/// DIDComm-only mediator doesn't advertise a transport it can't serve. A no-op
/// when no such service is present (e.g. a forked template without one).
fn strip_tsp_service(did_document: &mut serde_json::Value) {
    use serde_json::Value;

    if let Some(services) = did_document
        .get_mut("service")
        .and_then(Value::as_array_mut)
    {
        services.retain(|svc| {
            !svc.get("type").is_some_and(|t| match t {
                Value::String(s) => s == "TSPTransport",
                Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some("TSPTransport")),
                _ => false,
            })
        });
    }
}

/// Convert a did:webvh log entry into the equivalent did:web DID document.
///
/// Re-exported from `affinidi-messaging-mediator-common` so the wizard's
/// `did-web.json` operator artefact and the mediator runtime's
/// `/.well-known/did.json` body share one tested rewrite implementation.
/// Returns `(did:web identifier, pretty-printed did.json document)`.
///
/// The returned document is an operator artefact for hosting the DID
/// under did:web (e.g. at a web server's `/.well-known/did.json`). It is
/// **not** consumed by the mediator runtime, which serves its own DID
/// document from the webvh log (`did_web_self_hosted` → `did.jsonl`).
pub use affinidi_messaging_mediator_common::did_web::webvh_log_to_did_web;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn aliases(did_doc: &str) -> Vec<String> {
        let entry: Value = serde_json::from_str(did_doc).unwrap();
        entry["state"]["alsoKnownAs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// #150: the generated log can actually be updated with the keys the
    /// wizard stores. The keys go through the same JSON round-trip as the
    /// secret-backend entry; the update is a pre-rotation step — signed by
    /// the committed next key, committing to a fresh one — and the
    /// two-entry log validates end to end.
    #[tokio::test]
    async fn the_stored_keys_perform_a_log_update() {
        use didwebvh_rs::log_entry::LogEntry;
        use didwebvh_rs::prelude::{DIDWebVHState, Multibase};

        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[],
            false,
        )
        .await
        .unwrap();

        // What the secret backend holds, and what an operator reads back.
        let stored = serde_json::to_vec(&result.update_keys).unwrap();
        let keys: WebvhUpdateKeys = serde_json::from_slice(&stored).unwrap();

        // The first entry commits to the next key's hash, not its pubkey.
        let first: Value = serde_json::from_str(&result.did_doc).unwrap();
        let committed = first["parameters"]["nextKeyHashes"][0].as_str().unwrap();
        assert_eq!(
            committed,
            keys.next_key.get_public_keymultibase_hash().unwrap()
        );
        assert_ne!(committed, keys.next_key.get_public_keymultibase().unwrap());
        assert_eq!(
            first["parameters"]["updateKeys"][0].as_str().unwrap(),
            keys.update_key.get_public_keymultibase().unwrap()
        );

        // Load the log and validate it.
        let entry = LogEntry::deserialize_string(&result.did_doc, None).unwrap();
        let mut state = DIDWebVHState::from_log_entries(vec![entry]);
        state.validate().unwrap().assert_complete().unwrap();

        // One update: rotate to the pre-committed key, committing to a new one.
        let fresh_next = webvh_signing_key("test next").unwrap();
        let mut params = state
            .log_entries()
            .last()
            .unwrap()
            .validated_parameters
            .clone();
        params.update_keys = Some(Arc::new(vec![Multibase::new(
            keys.next_key.get_public_keymultibase().unwrap(),
        )]));
        params.next_key_hashes = Some(Arc::new(vec![Multibase::new(
            fresh_next.get_public_keymultibase_hash().unwrap(),
        )]));
        let doc = state.log_entries().last().unwrap().get_state().clone();
        state
            .create_log_entry(None, &doc, &params, &keys.next_key)
            .await
            .expect("the stored next key must authorise the update");

        // The two-entry log re-validates from scratch.
        let entries: Vec<LogEntry> = state
            .log_entries()
            .iter()
            .map(|e| e.log_entry.clone())
            .collect();
        assert_eq!(entries.len(), 2);
        let mut replay = DIDWebVHState::from_log_entries(entries);
        replay.validate().unwrap().assert_complete().unwrap();

        // A key that was never committed to cannot sign the update.
        let mut state = DIDWebVHState::from_log_entries(vec![
            LogEntry::deserialize_string(&result.did_doc, None).unwrap(),
        ]);
        state.validate().unwrap().assert_complete().unwrap();
        let stranger = webvh_signing_key("stranger").unwrap();
        assert!(
            state
                .create_log_entry(None, &doc, &params, &stranger)
                .await
                .is_err()
        );
    }

    /// By default the log lists its did:scid alias, and the mediator is
    /// presented as did:webvh with its secrets keyed under that DID.
    #[tokio::test]
    async fn default_lists_the_did_scid_alias() {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[],
            false,
        )
        .await
        .unwrap();
        let webvh_did = log_webvh_did(&result.did_doc).unwrap();
        assert!(result.did.starts_with("did:webvh:"));
        assert_eq!(result.did, webvh_did);
        assert_eq!(
            aliases(&result.did_doc),
            vec![didwebvh_rs::DIDWebVHState::convert_webvh_id_to_scid_id(
                &webvh_did
            )]
        );
        assert_eq!(result.secrets[0].id, format!("{webvh_did}#key-0"));
    }

    #[tokio::test]
    async fn the_alias_can_be_left_out() {
        let result = generate_did_webvh_as(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[],
            false,
            WebvhIdentity {
                present_as_scid: false,
                scid_also_known_as: false,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(aliases(&result.did_doc).is_empty());
    }

    /// Presented as did:scid: the DID is the did:scid DID URL with `src`, and
    /// the runtime secrets are keyed under the bare did:scid — the key ids its
    /// own document lists — while the log itself is the same did:webvh log.
    #[tokio::test]
    async fn presenting_as_did_scid_keys_secrets_under_the_bare_did() {
        let result = generate_did_webvh_as(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[KeySuite::P256],
            false,
            witnessed_scid(),
        )
        .await
        .unwrap();
        let webvh_did = log_webvh_did(&result.did_doc).unwrap();
        let scid = webvh_did.split(':').nth(2).unwrap();
        let bare = format!("did:scid:vh:1:{scid}");
        assert_eq!(result.did, format!("{bare}?src=mediator.example.com"));
        assert!(aliases(&result.did_doc).contains(&result.did));
        let ids: Vec<&str> = result.secrets.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(
            ids,
            ["key-0", "key-1", "key-2", "key-3"]
                .iter()
                .map(|k| format!("{bare}#{k}"))
                .collect::<Vec<_>>()
        );

        // The native document lists exactly these key ids.
        let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
        let native = didwebvh_rs::did_web::to_scid_did_document(&entry["state"]).unwrap();
        let vm_ids: Vec<&str> = native["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .map(|vm| vm["id"].as_str().unwrap())
            .collect();
        assert_eq!(vm_ids, ids);
    }

    /// A did:scid presentation that VTI-KEY-165 allows: two witnesses, both
    /// needed, and an hour's ttl.
    fn witnessed_scid() -> WebvhIdentity {
        WebvhIdentity {
            present_as_scid: true,
            scid_also_known_as: true,
            witnesses: vec![
                webvh_signing_key("w1")
                    .unwrap()
                    .id
                    .split('#')
                    .next()
                    .unwrap()
                    .to_string(),
                webvh_signing_key("w2")
                    .unwrap()
                    .id
                    .split('#')
                    .next()
                    .unwrap()
                    .to_string(),
            ],
            witness_threshold: 2,
            ttl: Some(3600),
        }
    }

    /// VTI-KEY-165: no did:scid identity without witnesses from version 1
    /// and a bounded ttl.
    #[tokio::test]
    async fn presenting_as_did_scid_needs_witnesses_and_a_bounded_ttl() {
        let refused = [
            WebvhIdentity {
                witnesses: vec![],
                witness_threshold: 0,
                ..witnessed_scid()
            },
            WebvhIdentity {
                witness_threshold: 0,
                ..witnessed_scid()
            },
            WebvhIdentity {
                witness_threshold: 3,
                ..witnessed_scid()
            },
            WebvhIdentity {
                ttl: None,
                ..witnessed_scid()
            },
            WebvhIdentity {
                ttl: Some(0),
                ..witnessed_scid()
            },
            WebvhIdentity {
                ttl: Some(MAX_SCID_TTL_SECS + 1),
                ..witnessed_scid()
            },
            WebvhIdentity {
                witnesses: vec!["https://witness.example.com".into()],
                witness_threshold: 1,
                ..witnessed_scid()
            },
        ];
        for identity in refused {
            assert!(identity.check().is_err(), "{identity:?}");
            assert!(
                generate_did_webvh_as(
                    "https://mediator.example.com",
                    "https://mediator.example.com/mediator/v1",
                    &[],
                    false,
                    identity.clone(),
                )
                .await
                .is_err(),
                "{identity:?}"
            );
        }
        // A plain did:webvh needs neither.
        assert!(WebvhIdentity::default().check().is_ok());
    }

    /// The witnessed log states its witnesses and ttl from version 1, keeps
    /// its did:scid alias, and verifies as a did:webvh log entry.
    #[tokio::test]
    async fn a_did_scid_log_is_witnessed_from_its_first_version() {
        let identity = witnessed_scid();
        let result = generate_did_webvh_as(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[],
            false,
            identity.clone(),
        )
        .await
        .unwrap();
        let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
        let params = &entry["parameters"];
        assert_eq!(params["ttl"], 3600);
        assert_eq!(params["witness"]["threshold"], 2);
        let ids: Vec<&str> = params["witness"]["witnesses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, identity.witnesses);
        assert!(aliases(&result.did_doc).contains(&result.did));
        assert!(result.did.starts_with("did:scid:vh:1:"));
        // No `{DID}` sentinel survives.
        assert!(!result.did_doc.contains("{DID}"));
        LogEntry::deserialize_string(&result.did_doc, None)
            .unwrap()
            .verify_log_entry(None, None)
            .unwrap();
    }

    #[tokio::test]
    async fn presenting_as_did_scid_needs_the_alias() {
        assert!(
            generate_did_webvh_as(
                "https://mediator.example.com",
                "https://mediator.example.com/mediator/v1",
                &[],
                false,
                WebvhIdentity {
                    scid_also_known_as: false,
                    ..witnessed_scid()
                },
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn webvh_matches_canonical_mediator_template() {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[],
            false,
        )
        .await
        .unwrap();
        // Two runtime secrets: signing + key agreement.
        assert_eq!(result.secrets.len(), 2);

        let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
        let doc = &entry["state"];

        // Canonical shape from the `didcomm-mediator` template:
        // - 2 verification methods (`#key-0`, `#key-1`), both `Multikey`
        // - assertionMethod + authentication -> `#key-0`
        // - keyAgreement -> `#key-1`
        // - DIDCommMessaging service (`#service`) with two serviceEndpoint
        //   entries carrying `uri`, `accept`, `routingKeys` for HTTP + WSS
        // - Authentication service (`#auth`) pointing at `{URL}/authenticate`
        let vms = doc["verificationMethod"].as_array().unwrap();
        assert_eq!(vms.len(), 2);
        assert!(vms.iter().all(|vm| vm["type"] == "Multikey"));
        assert!(vms[0]["id"].as_str().unwrap().ends_with("#key-0"));
        assert!(vms[1]["id"].as_str().unwrap().ends_with("#key-1"));

        assert_eq!(doc["assertionMethod"].as_array().unwrap().len(), 1);
        assert_eq!(doc["authentication"].as_array().unwrap().len(), 1);
        assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 1);

        // Locate services by `type` rather than position — the canonical
        // preference order is not this test's concern.
        let services = doc["service"].as_array().unwrap();
        // TSP was NOT enabled, so the template's unconditional `#tsp` service
        // must be stripped — a DIDComm-only mediator must not advertise TSP.
        assert!(
            !services
                .iter()
                .any(|svc| service_type_is(svc, "TSPTransport")),
            "TSPTransport must be stripped when TSP is disabled"
        );
        let didcomm = services
            .iter()
            .find(|svc| service_type_is(svc, "DIDCommMessaging"))
            .expect("DIDCommMessaging service present");
        assert!(didcomm["id"].as_str().unwrap().ends_with("#service"));
        let endpoints = didcomm["serviceEndpoint"].as_array().unwrap();
        assert_eq!(endpoints.len(), 2);
        assert_eq!(
            endpoints[0]["uri"].as_str().unwrap(),
            "https://mediator.example.com/mediator/v1"
        );
        // WS_URL is auto-derived by the template renderer: scheme swap
        // plus `/ws` suffix on the path.
        assert_eq!(
            endpoints[1]["uri"].as_str().unwrap(),
            "wss://mediator.example.com/mediator/v1/ws"
        );
        let accept = endpoints[0]["accept"].as_array().unwrap();
        assert_eq!(accept.len(), 1);
        assert_eq!(accept[0], "didcomm/v2");

        let auth = services
            .iter()
            .find(|svc| service_type_is(svc, "Authentication"))
            .expect("Authentication service present");
        assert!(auth["id"].as_str().unwrap().ends_with("#auth"));
        assert_eq!(
            auth["serviceEndpoint"].as_str().unwrap(),
            "https://mediator.example.com/mediator/v1/authenticate"
        );
    }

    #[tokio::test]
    async fn webvh_p256_suite_adds_signing_and_key_agreement_keys() {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[KeySuite::P256],
            false,
        )
        .await
        .unwrap();

        // Four runtime secrets now: Ed25519 + X25519 + P-256 signing + P-256 KA.
        assert_eq!(result.secrets.len(), 4);
        assert!(result.secrets[0].id.ends_with("#key-0"));
        assert!(result.secrets[1].id.ends_with("#key-1"));
        assert!(result.secrets[2].id.ends_with("#key-2"));
        assert!(result.secrets[3].id.ends_with("#key-3"));
        use affinidi_secrets_resolver::secrets::KeyType;
        assert!(matches!(result.secrets[2].get_key_type(), KeyType::P256));
        assert!(matches!(result.secrets[3].get_key_type(), KeyType::P256));

        let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
        let doc = &entry["state"];

        // Four verification methods; the P-256 pair are `#key-2` / `#key-3`,
        // both `Multikey`, and the relationship arrays grew to two entries.
        let vms = doc["verificationMethod"].as_array().unwrap();
        assert_eq!(vms.len(), 4);
        assert!(vms.iter().all(|vm| vm["type"] == "Multikey"));
        assert!(vms[2]["id"].as_str().unwrap().ends_with("#key-2"));
        assert!(vms[3]["id"].as_str().unwrap().ends_with("#key-3"));
        // P-256 Multikey multibase uses the `zDna…` (0x1200) prefix.
        assert!(
            vms[2]["publicKeyMultibase"]
                .as_str()
                .unwrap()
                .starts_with("zDn")
        );
        assert!(
            vms[3]["publicKeyMultibase"]
                .as_str()
                .unwrap()
                .starts_with("zDn")
        );

        let auth = doc["authentication"].as_array().unwrap();
        assert_eq!(auth.len(), 2);
        assert!(auth[1].as_str().unwrap().ends_with("#key-2"));
        let assertion = doc["assertionMethod"].as_array().unwrap();
        assert_eq!(assertion.len(), 2);
        assert!(assertion[1].as_str().unwrap().ends_with("#key-2"));
        let ka = doc["keyAgreement"].as_array().unwrap();
        assert_eq!(ka.len(), 2);
        assert!(ka[1].as_str().unwrap().ends_with("#key-3"));

        // The webvh SCID sentinel must be fully resolved — no `{DID}` token
        // survives in the var-injected P-256 methods.
        assert!(!result.did_doc.contains("{DID}"));
    }

    #[tokio::test]
    async fn webvh_secp256k1_suite_adds_signing_and_key_agreement_keys() {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[KeySuite::P256, KeySuite::Secp256k1],
            false,
        )
        .await
        .unwrap();

        use affinidi_secrets_resolver::secrets::KeyType;
        // Six runtime secrets: Ed25519 + X25519 + P-256(sign,KA) + secp256k1(sign,KA).
        assert_eq!(result.secrets.len(), 6);
        assert!(result.secrets[4].id.ends_with("#key-4"));
        assert!(result.secrets[5].id.ends_with("#key-5"));
        assert!(matches!(
            result.secrets[4].get_key_type(),
            KeyType::Secp256k1
        ));
        assert!(matches!(
            result.secrets[5].get_key_type(),
            KeyType::Secp256k1
        ));

        let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
        let doc = &entry["state"];

        // Six verification methods; the secp256k1 pair are `#key-4` / `#key-5`.
        let vms = doc["verificationMethod"].as_array().unwrap();
        assert_eq!(vms.len(), 6);
        assert!(vms[4]["id"].as_str().unwrap().ends_with("#key-4"));
        assert!(vms[5]["id"].as_str().unwrap().ends_with("#key-5"));
        assert_eq!(vms[5]["type"], "Multikey");
        // secp256k1 multikeys use the `zQ3s` multibase prefix.
        assert!(
            vms[5]["publicKeyMultibase"]
                .as_str()
                .unwrap()
                .starts_with("zQ3s")
        );

        // The secp256k1 keys join the relationship arrays.
        let auth = doc["authentication"].as_array().unwrap();
        assert!(auth.iter().any(|a| a.as_str().unwrap().ends_with("#key-4")));
        let assertion = doc["assertionMethod"].as_array().unwrap();
        assert!(
            assertion
                .iter()
                .any(|a| a.as_str().unwrap().ends_with("#key-4"))
        );
        let ka = doc["keyAgreement"].as_array().unwrap();
        assert!(ka.iter().any(|k| k.as_str().unwrap().ends_with("#key-5")));

        // SCID sentinel fully resolved in the injected methods too.
        assert!(!result.did_doc.contains("{DID}"));
    }

    /// The secp256k1 suite alone (no P-256) keeps its suite-stable `#key-4` /
    /// `#key-5` slots — the numbering gap at `#key-2`/`#key-3` is intentional
    /// so the two suites never collide.
    #[tokio::test]
    async fn webvh_secp256k1_suite_alone_keeps_key4_key5_slots() {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[KeySuite::Secp256k1],
            false,
        )
        .await
        .unwrap();

        use affinidi_secrets_resolver::secrets::KeyType;
        // Four runtime secrets: Ed25519 + X25519 + secp256k1(sign, KA).
        assert_eq!(result.secrets.len(), 4);
        assert!(result.secrets[2].id.ends_with("#key-4"));
        assert!(result.secrets[3].id.ends_with("#key-5"));
        assert!(matches!(
            result.secrets[2].get_key_type(),
            KeyType::Secp256k1
        ));
        assert!(matches!(
            result.secrets[3].get_key_type(),
            KeyType::Secp256k1
        ));

        let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
        let doc = &entry["state"];
        let vms = doc["verificationMethod"].as_array().unwrap();
        assert_eq!(vms.len(), 4);
        assert!(vms[2]["id"].as_str().unwrap().ends_with("#key-4"));
        assert!(vms[3]["id"].as_str().unwrap().ends_with("#key-5"));
        assert!(!result.did_doc.contains("{DID}"));
    }

    /// The check a sender runs before it packs a hybrid envelope
    /// (`recipient_pq_key`) finds a key only with an ML-KEM suite; every
    /// published ML-KEM key has its stored secret, and `ml-kem-1024` also
    /// publishes ML-KEM-768 for senders without ML-KEM-1024.
    #[tokio::test]
    async fn ml_kem_suites_opt_in_to_pq_hybrid() {
        use affinidi_did_common::{DocumentExt, key_negotiation::recipient_pq_key};
        use affinidi_secrets_resolver::secrets::KeyType;

        let cases: [(&[KeySuite], &[KeyType]); 4] = [
            (&[], &[]),
            (&[KeySuite::MlKem768], &[KeyType::MlKem768]),
            (
                &[KeySuite::MlKem1024],
                &[KeyType::MlKem768, KeyType::MlKem1024],
            ),
            (
                &[KeySuite::MlKem768, KeySuite::MlKem1024],
                &[KeyType::MlKem768, KeyType::MlKem1024],
            ),
        ];
        for (suites, expected) in cases {
            let result = generate_did_webvh(
                "https://mediator.example.com",
                "https://mediator.example.com/mediator/v1",
                suites,
                false,
            )
            .await
            .unwrap();
            let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
            let state = &entry["state"];
            let doc: affinidi_did_common::Document = serde_json::from_value(state.clone()).unwrap();
            let opted_in = recipient_pq_key(&doc, &doc.find_key_agreement(None)).is_some();
            assert_eq!(opted_in, !expected.is_empty(), "{suites:?}");

            let ml_kem: Vec<&Secret> = result
                .secrets
                .iter()
                .filter(|s| matches!(s.get_key_type(), KeyType::MlKem768 | KeyType::MlKem1024))
                .collect();
            let types: Vec<KeyType> = ml_kem.iter().map(|s| s.get_key_type()).collect();
            assert_eq!(types, expected, "{suites:?}");
            for secret in ml_kem {
                let vm = state["verificationMethod"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|vm| vm["id"] == secret.id.as_str())
                    .unwrap_or_else(|| panic!("{} not published", secret.id));
                assert_eq!(
                    vm["publicKeyMultibase"],
                    secret.get_public_keymultibase().unwrap().as_str()
                );
                assert!(
                    state["keyAgreement"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(secret.id))
                );
            }
            for endpoint in state["service"][0]["serviceEndpoint"].as_array().unwrap() {
                let profiles = endpoint["accept"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|a| *a == PQ_HYBRID_PROFILE)
                    .count();
                assert_eq!(profiles, usize::from(opted_in), "{suites:?}");
            }
        }
    }

    #[tokio::test]
    async fn webvh_key_ids_match_final_did() {
        let result = generate_did_webvh(
            "mediator.example.com",
            "https://mediator.example.com",
            &[],
            false,
        )
        .await
        .unwrap();
        for secret in &result.secrets {
            assert!(secret.id.starts_with(&result.did));
        }
        assert!(result.secrets[0].id.ends_with("#key-0"));
        assert!(result.secrets[1].id.ends_with("#key-1"));
    }

    #[tokio::test]
    async fn did_web_export_rewrites_every_self_reference() {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[],
            false,
        )
        .await
        .unwrap();

        let (web_did, doc_str) = webvh_log_to_did_web(&result.did_doc, &result.did).unwrap();

        // The webvh DID is `did:webvh:{scid}:mediator.example.com`, so the
        // did:web form drops the scid segment.
        assert_eq!(web_did, "did:web:mediator.example.com");

        // No trace of the webvh identifier (or the bare `did:webvh:`
        // method prefix) should survive anywhere in the document.
        assert!(!doc_str.contains("did:webvh:"));
        assert!(!doc_str.contains(&result.did));

        let doc: Value = serde_json::from_str(&doc_str).unwrap();
        assert_eq!(doc["id"], web_did);
        // Verification-method + service self-references were all rewritten.
        for vm in doc["verificationMethod"].as_array().unwrap() {
            assert!(vm["id"].as_str().unwrap().starts_with("did:web:"));
        }
        for svc in doc["service"].as_array().unwrap() {
            assert!(svc["id"].as_str().unwrap().starts_with("did:web:"));
        }
    }

    #[tokio::test]
    async fn did_web_export_errors_on_log_without_state() {
        let err = webvh_log_to_did_web(r#"{"versionId":"1-abc"}"#, "did:webvh:QmScId:example.com")
            .unwrap_err();
        assert!(err.to_string().contains("state"));
    }

    #[tokio::test]
    async fn webvh_tsp_enabled_bakes_in_tsptransport_service() {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            &[],
            true,
        )
        .await
        .unwrap();

        // Keys are unchanged by the TSP service — it reuses the mediator's
        // existing Ed25519 signing + X25519 key-agreement keys.
        assert_eq!(result.secrets.len(), 2);

        let entry: Value = serde_json::from_str(&result.did_doc).unwrap();
        let doc = &entry["state"];
        let services = doc["service"].as_array().unwrap();

        let tsp = services
            .iter()
            .find(|svc| service_type_is(svc, "TSPTransport"))
            .expect("TSPTransport service baked in");

        // The `{DID}#tsp` sentinel was resolved to the final DID by create_did.
        let tsp_id = tsp["id"].as_str().unwrap();
        assert!(tsp_id.ends_with("#tsp"));
        assert!(tsp_id.starts_with(&result.did));
        assert!(!result.did_doc.contains("{DID}"));

        // Endpoint mirrors the DIDComm HTTP endpoint (shared `/inbound`).
        assert_eq!(
            tsp["serviceEndpoint"].as_str().unwrap(),
            "https://mediator.example.com/mediator/v1"
        );

        // DIDComm service is untouched.
        assert!(
            services
                .iter()
                .any(|svc| service_type_is(svc, "DIDCommMessaging"))
        );
    }

    #[test]
    fn augment_is_idempotent_when_tsp_already_present() {
        // A document that already advertises TSP is left unchanged.
        let mut doc: Value = serde_json::from_str(
            r#"{"service":[{"id":"{DID}#tsp","type":["TSPTransport"],"serviceEndpoint":"https://x/"}]}"#,
        )
        .unwrap();
        let before = doc.clone();
        augment_webvh_doc_with_tsp_service(&mut doc).unwrap();
        assert_eq!(doc, before);
    }

    #[test]
    fn augment_errors_without_a_didcomm_endpoint_to_mirror() {
        let mut doc: Value = serde_json::from_str(
            r#"{"service":[{"id":"{DID}#auth","type":["Authentication"],"serviceEndpoint":"https://x/authenticate"}]}"#,
        )
        .unwrap();
        let err = augment_webvh_doc_with_tsp_service(&mut doc).unwrap_err();
        assert!(err.to_string().contains("DIDCommMessaging"));
    }

    #[test]
    fn strip_removes_tsp_but_keeps_other_services() {
        let mut doc: Value = serde_json::from_str(
            r#"{"service":[
                {"id":"{DID}#service","type":["DIDCommMessaging"],"serviceEndpoint":[{"uri":"https://x/"}]},
                {"id":"{DID}#tsp","type":["TSPTransport"],"serviceEndpoint":"https://x/"},
                {"id":"{DID}#auth","type":["Authentication"],"serviceEndpoint":"https://x/authenticate"}
            ]}"#,
        )
        .unwrap();
        strip_tsp_service(&mut doc);
        let services = doc["service"].as_array().unwrap();
        assert_eq!(services.len(), 2);
        assert!(
            !services
                .iter()
                .any(|s| s["type"] == json!(["TSPTransport"]))
        );
        assert!(
            services
                .iter()
                .any(|s| s["type"] == json!(["DIDCommMessaging"]))
        );
        assert!(
            services
                .iter()
                .any(|s| s["type"] == json!(["Authentication"]))
        );
    }

    #[test]
    fn strip_is_a_noop_without_a_tsp_service() {
        let src = r#"{"service":[{"id":"{DID}#service","type":["DIDCommMessaging"],"serviceEndpoint":[{"uri":"https://x/"}]}]}"#;
        let mut doc: Value = serde_json::from_str(src).unwrap();
        let before = doc.clone();
        strip_tsp_service(&mut doc);
        assert_eq!(doc, before);
    }
}
