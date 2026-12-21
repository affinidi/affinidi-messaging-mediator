//! Keys from the VTA must be this mediator's own keys.
//!
//! The VTA signs every reply and the SDK checks that signature, so nobody
//! between the two can plant keys. A VTA that is wrong (a stale or misrouted
//! context) or compromised can still sign a bundle for another DID, or keys
//! the mediator's DID document does not publish. Before installing a bundle,
//! at boot or on refresh, the mediator checks that:
//!
//! 1. the bundle's DID is the DID it is configured to run as (`mediator_did`
//!    in `mediator.toml`, when it is set), and
//! 2. every key in it whose id the DID document publishes derives the public
//!    key published under that id, and at least one key is published.
//!
//! A key whose id the document does not publish is installed, and named in
//! the log: a key change is make-before-break, so the VTA delivers a new key
//! before the document publishes it, and a key the document has dropped can
//! stay until messages sealed to it have drained. Such a key cannot take
//! over the mediator's identity, since no one resolving its DID finds it;
//! a key under a published id that does not match is refused.
//!
//! When the DID document cannot be resolved at boot, the bundle is accepted
//! only if this exact bundle (DID and public keys) passed the check before:
//! a fingerprint of it is stored in the secret backend after each check
//! passes. Errors and logs name key ids, never key material.

use crate::error_codes;
use affinidi_did_common::{
    Document, DocumentExt, verification_method::VerificationMethod,
    verification_method::VerificationRelationship,
};
use affinidi_messaging_mediator_common::{MediatorSecrets, errors::MediatorError};
use affinidi_secrets_resolver::secrets::Secret;
use std::fmt;
use tracing::{info, warn};

/// Backend entry holding the fingerprint of the last bundle that passed the
/// check (see [`bundle_fingerprint`]). Public keys only: nothing secret.
pub(crate) const VERIFIED_BUNDLE_KEY: &str = "mediator_vta_verified_bundle";
const VERIFIED_BUNDLE_KIND: &str = "vta-verified-bundle";

/// Why a bundle does not belong to this mediator.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyBindingError {
    /// The bundle is for another DID than the one this mediator runs as.
    DidMismatch { expected: String, bundle: String },
    /// The bundle has no keys this mediator can install.
    NoKeys,
    /// None of the bundle's keys is published in the DID document.
    NonePublished,
    /// The DID document publishes another public key under this key's id.
    KeyMismatch { key_id: String },
    /// This key's public key, or the one the DID document publishes for it,
    /// could not be read.
    Unreadable { key_id: String, reason: String },
}

impl fmt::Display for KeyBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DidMismatch { expected, bundle } => write!(
                f,
                "the VTA bundle is for DID {bundle}, but this mediator is configured as {expected}"
            ),
            Self::NoKeys => write!(f, "the VTA bundle has no operating keys"),
            Self::NonePublished => write!(
                f,
                "none of the VTA bundle's keys is a verification method of the mediator's \
                 DID document"
            ),
            Self::KeyMismatch { key_id } => write!(
                f,
                "key '{key_id}' does not match the public key the mediator's DID document \
                 publishes under that id"
            ),
            Self::Unreadable { key_id, reason } => {
                write!(f, "could not compare key '{key_id}': {reason}")
            }
        }
    }
}

/// What the boot check needs besides the keys themselves.
pub(crate) struct BundleBinding<'a> {
    /// `mediator_did` from `mediator.toml`, when it is set.
    pub configured_did: Option<&'a str>,
    /// The DID the VTA bundle is for.
    pub bundle_did: &'a str,
    /// The mediator's own DID document, or why it could not be resolved.
    pub document: &'a Result<Document, String>,
    /// Where the fingerprint of the last verified bundle is kept.
    pub backend: &'a MediatorSecrets,
}

/// Step 1: the bundle is for the DID this mediator runs as.
pub(crate) fn check_bundle_did(expected: &str, bundle_did: &str) -> Result<(), KeyBindingError> {
    if expected == bundle_did {
        Ok(())
    } else {
        Err(KeyBindingError::DidMismatch {
            expected: expected.to_string(),
            bundle: bundle_did.to_string(),
        })
    }
}

/// Step 2: every key whose id `doc` publishes derives the public key
/// published under that id, and at least one is published. Returns the ids
/// of the keys `doc` does not publish (see the module notes).
pub(crate) fn check_keys_match_document(
    doc: &Document,
    secrets: &[Secret],
) -> Result<Vec<String>, KeyBindingError> {
    if secrets.is_empty() {
        return Err(KeyBindingError::NoKeys);
    }
    let mut unpublished = Vec::new();
    for secret in secrets {
        let Some(vm) = find_verification_method(doc, &secret.id) else {
            unpublished.push(secret.id.clone());
            continue;
        };
        let unreadable = |reason: String| KeyBindingError::Unreadable {
            key_id: secret.id.clone(),
            reason,
        };
        let (published_codec, published) = vm
            .decode_public_key()
            .map_err(|e| unreadable(format!("DID document: {e}")))?;
        let derived = secret
            .get_public_keymultibase()
            .map_err(|e| unreadable(format!("bundle key: {e}")))?;
        let (derived_codec, derived) = affinidi_encoding::decode_multikey_with_codec(&derived)
            .map_err(|e| unreadable(format!("bundle key: {e}")))?;
        if published_codec != derived_codec || compress_sec1(&published) != compress_sec1(&derived)
        {
            return Err(KeyBindingError::KeyMismatch {
                key_id: secret.id.clone(),
            });
        }
    }
    if unpublished.len() == secrets.len() {
        return Err(KeyBindingError::NonePublished);
    }
    Ok(unpublished)
}

/// Log the keys a bundle carries that the DID document does not publish.
fn note_unpublished(unpublished: &[String]) {
    if !unpublished.is_empty() {
        info!(
            keys = ?unpublished,
            "VTA operating keys not (or not yet) in the mediator's DID document; installed \
             for a key change in progress"
        );
    }
}

/// The boot check, run before the bundle's keys are installed.
///
/// A mismatch, or a DID document that cannot be resolved for a bundle that
/// never passed the check, refuses startup.
pub(crate) async fn verify_bundle_at_boot(
    binding: &BundleBinding<'_>,
    secrets: &[Secret],
) -> Result<(), MediatorError> {
    let refuse = |why: String| {
        MediatorError::ConfigError(
            error_codes::CONFIG_ERROR,
            "NA".into(),
            format!("Refusing the operating keys from the VTA: {why}"),
        )
    };

    match binding.configured_did {
        Some(expected) => {
            check_bundle_did(expected, binding.bundle_did).map_err(|e| refuse(e.to_string()))?
        }
        None => warn!(
            bundle_did = %binding.bundle_did,
            "mediator_did is not set in mediator.toml, so the DID of the VTA bundle is not \
             pinned. Set it to this mediator's DID to have a bundle for any other DID refused."
        ),
    }

    let fingerprint =
        bundle_fingerprint(binding.bundle_did, secrets).map_err(|e| refuse(e.to_string()))?;

    match binding.document {
        Ok(doc) => {
            let unpublished =
                check_keys_match_document(doc, secrets).map_err(|e| refuse(e.to_string()))?;
            note_unpublished(&unpublished);
            remember_verified(binding.backend, &fingerprint).await;
            info!(
                keys = secrets.len(),
                "VTA operating keys match the mediator's published DID document"
            );
            Ok(())
        }
        Err(resolve_error) => {
            let verified_before = binding
                .backend
                .load_entry::<String>(VERIFIED_BUNDLE_KEY, VERIFIED_BUNDLE_KIND)
                .await
                .ok()
                .flatten()
                .is_some_and(|stored| stored == fingerprint);
            if verified_before {
                warn!(
                    error = %resolve_error,
                    "Could not resolve the mediator's own DID document; using the VTA keys \
                     because this same bundle matched the document at an earlier boot"
                );
                Ok(())
            } else {
                Err(refuse(format!(
                    "the mediator's own DID document could not be resolved ({resolve_error}), \
                     and this bundle has not been checked against it before"
                )))
            }
        }
    }
}

/// The refresh check: a bundle that fails it is not installed, and the
/// mediator keeps the keys it has.
#[cfg(feature = "vta")]
pub(crate) fn verify_bundle_on_refresh(
    mediator_did: &str,
    bundle_did: &str,
    document: Result<&Document, String>,
    secrets: &[Secret],
) -> Result<(), String> {
    check_bundle_did(mediator_did, bundle_did).map_err(|e| e.to_string())?;
    let doc = document.map_err(|e| {
        format!(
            "the mediator's own DID document could not be resolved ({e}), so it was not checked"
        )
    })?;
    let unpublished = check_keys_match_document(doc, secrets).map_err(|e| e.to_string())?;
    note_unpublished(&unpublished);
    Ok(())
}

/// SHA-256 over the bundle's DID and its keys' ids and public keys, sorted
/// by id. Public material only.
pub(crate) fn bundle_fingerprint(
    bundle_did: &str,
    secrets: &[Secret],
) -> Result<String, KeyBindingError> {
    let mut keys = secrets
        .iter()
        .map(|s| {
            s.get_public_keymultibase()
                .map(|public| format!("{}={public}", s.id))
                .map_err(|e| KeyBindingError::Unreadable {
                    key_id: s.id.clone(),
                    reason: e.to_string(),
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    keys.sort();
    Ok(sha256::digest(format!("{bundle_did}\n{}", keys.join("\n"))))
}

async fn remember_verified(backend: &MediatorSecrets, fingerprint: &str) {
    let stored = backend
        .load_entry::<String>(VERIFIED_BUNDLE_KEY, VERIFIED_BUNDLE_KIND)
        .await
        .ok()
        .flatten();
    if stored.as_deref() == Some(fingerprint) {
        return;
    }
    if let Err(e) = backend
        .store_entry(
            VERIFIED_BUNDLE_KEY,
            VERIFIED_BUNDLE_KIND,
            &fingerprint.to_string(),
        )
        .await
    {
        // Not fatal: the next boot simply needs the DID document to resolve.
        warn!("Could not record the verified VTA bundle in the secret backend: {e}");
    }
}

/// The verification method `id` names: listed in `verificationMethod`, or
/// embedded in a verification relationship.
fn find_verification_method<'a>(doc: &'a Document, id: &str) -> Option<&'a VerificationMethod> {
    if let Some(vm) = doc.get_verification_method(id) {
        return Some(vm);
    }
    let absolute = affinidi_did_common::document::absolutize_reference(id, doc.id.as_str());
    let id = absolute.as_deref().unwrap_or(id);
    if let Some(vm) = doc.get_verification_method(id) {
        return Some(vm);
    }
    doc.authentication
        .iter()
        .chain(&doc.assertion_method)
        .chain(&doc.key_agreement)
        .chain(&doc.capability_invocation)
        .chain(&doc.capability_delegation)
        .find_map(|rel| match rel {
            VerificationRelationship::VerificationMethod(vm)
                if affinidi_did_common::scid::same_reference(vm.id.as_str(), id) =>
            {
                Some(vm.as_ref())
            }
            _ => None,
        })
}

/// An uncompressed SEC1 point (`0x04 || x || y`) in compressed form, so a
/// JWK-published EC key compares equal to the same key in multibase form.
/// Any other key is returned as it is.
fn compress_sec1(key: &[u8]) -> Vec<u8> {
    match key.split_first() {
        Some((0x04, xy)) if !xy.is_empty() && xy.len() % 2 == 0 => {
            let (x, y) = xy.split_at(xy.len() / 2);
            let prefix = 0x02 | (y[y.len() - 1] & 1);
            std::iter::once(prefix).chain(x.iter().copied()).collect()
        }
        _ => key.to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:web:mediator.example.com";

    fn secret(id: &str) -> Secret {
        Secret::generate_ed25519(Some(id), None)
    }

    fn document(keys: &[(&str, &Secret)]) -> Document {
        let vms: Vec<_> = keys
            .iter()
            .map(|(id, s)| {
                json!({
                    "id": id,
                    "type": "Multikey",
                    "controller": DID,
                    "publicKeyMultibase": s.get_public_keymultibase().unwrap(),
                })
            })
            .collect();
        serde_json::from_value(json!({
            "id": DID,
            "verificationMethod": vms,
            "authentication": keys.iter().map(|(id, _)| id).collect::<Vec<_>>(),
        }))
        .unwrap()
    }

    #[test]
    fn a_matching_bundle_passes() {
        let k0 = secret(&format!("{DID}#key-0"));
        let k1 = secret(&format!("{DID}#key-1"));
        let doc = document(&[(&k0.id, &k0), (&k1.id, &k1)]);
        assert_eq!(check_keys_match_document(&doc, &[k0, k1]), Ok(vec![]));
    }

    #[test]
    fn a_bundle_for_another_did_is_refused() {
        assert!(matches!(
            check_bundle_did(DID, "did:web:attacker.example.com"),
            Err(KeyBindingError::DidMismatch { .. })
        ));
        assert_eq!(check_bundle_did(DID, DID), Ok(()));
    }

    #[test]
    fn a_key_not_yet_published_is_reported_not_refused() {
        // Make-before-break: the VTA delivers a new key before the document
        // publishes it.
        let k0 = secret(&format!("{DID}#key-0"));
        let next = secret(&format!("{DID}#key-9"));
        let doc = document(&[(&k0.id, &k0)]);
        assert_eq!(
            check_keys_match_document(&doc, &[k0, next]),
            Ok(vec![format!("{DID}#key-9")])
        );
    }

    #[test]
    fn a_bundle_with_no_published_key_is_refused() {
        let k0 = secret(&format!("{DID}#key-0"));
        let other = secret(&format!("{DID}#key-9"));
        let doc = document(&[(&k0.id, &k0)]);
        assert_eq!(
            check_keys_match_document(&doc, &[other]),
            Err(KeyBindingError::NonePublished)
        );
    }

    #[test]
    fn another_key_under_a_valid_id_is_refused() {
        let published = secret(&format!("{DID}#key-0"));
        let planted = secret(&format!("{DID}#key-0"));
        let doc = document(&[(&published.id, &published)]);
        let err = check_keys_match_document(&doc, &[planted]).unwrap_err();
        assert_eq!(
            err,
            KeyBindingError::KeyMismatch {
                key_id: format!("{DID}#key-0")
            }
        );
        // The error names the key id, never key material.
        let shown = err.to_string();
        assert!(!shown.contains(&published.get_public_keymultibase().unwrap()));
    }

    #[test]
    fn an_empty_bundle_is_refused() {
        let k0 = secret(&format!("{DID}#key-0"));
        let doc = document(&[(&k0.id, &k0)]);
        assert_eq!(
            check_keys_match_document(&doc, &[]),
            Err(KeyBindingError::NoKeys)
        );
    }

    #[test]
    fn a_relative_key_id_matches_its_absolute_method() {
        let published = secret(&format!("{DID}#key-0"));
        let doc = document(&[(&published.id, &published)]);
        let mut relative = published.clone();
        relative.id = "#key-0".into();
        assert_eq!(check_keys_match_document(&doc, &[relative]), Ok(vec![]));
    }

    /// The TSP hybrid key arrives as a raw seed; its published Multikey must
    /// match what the seed derives, and another seed under its id must not.
    #[cfg(feature = "post-quantum")]
    #[test]
    fn a_hybrid_tsp_key_is_checked_like_any_other() {
        let id = format!("{DID}#key-2");
        let published = Secret::from_mlkem768_x25519_seed(Some(&id), &[3u8; 32]).unwrap();
        let doc = document(&[(&id, &published)]);
        let same = Secret::from_mlkem768_x25519_seed(Some(&id), &[3u8; 32]).unwrap();
        assert_eq!(check_keys_match_document(&doc, &[same]), Ok(vec![]));
        let other = Secret::from_mlkem768_x25519_seed(Some(&id), &[4u8; 32]).unwrap();
        assert_eq!(
            check_keys_match_document(&doc, &[other]),
            Err(KeyBindingError::KeyMismatch { key_id: id })
        );
    }

    #[test]
    fn a_jwk_published_ec_key_matches_its_multibase_form() {
        let k = Secret::generate_p256(Some(&format!("{DID}#key-0")), None).unwrap();
        let (_, compressed) =
            affinidi_encoding::decode_multikey_with_codec(&k.get_public_keymultibase().unwrap())
                .unwrap();
        let uncompressed = k.get_public_bytes();
        assert_eq!(compress_sec1(uncompressed), compressed);
    }

    #[test]
    fn the_fingerprint_ignores_order_and_changes_with_the_keys() {
        let k0 = secret(&format!("{DID}#key-0"));
        let k1 = secret(&format!("{DID}#key-1"));
        let a = bundle_fingerprint(DID, &[k0.clone(), k1.clone()]).unwrap();
        let b = bundle_fingerprint(DID, &[k1.clone(), k0.clone()]).unwrap();
        assert_eq!(a, b);
        let other = secret(&format!("{DID}#key-1"));
        assert_ne!(a, bundle_fingerprint(DID, &[k0.clone(), other]).unwrap());
        assert_ne!(a, bundle_fingerprint("did:web:other", &[k0, k1]).unwrap());
    }

    fn backend() -> MediatorSecrets {
        use affinidi_messaging_mediator_common::secrets::backends::MemoryStore;
        MediatorSecrets::new(std::sync::Arc::new(MemoryStore::new("memory")))
    }

    fn binding<'a>(
        configured_did: Option<&'a str>,
        document: &'a Result<Document, String>,
        backend: &'a MediatorSecrets,
    ) -> BundleBinding<'a> {
        BundleBinding {
            configured_did,
            bundle_did: DID,
            document,
            backend,
        }
    }

    #[tokio::test]
    async fn boot_accepts_a_matching_bundle_and_remembers_it() {
        let k0 = secret(&format!("{DID}#key-0"));
        let document = Ok(document(&[(&k0.id, &k0)]));
        let backend = backend();
        verify_bundle_at_boot(
            &binding(Some(DID), &document, &backend),
            std::slice::from_ref(&k0),
        )
        .await
        .unwrap();
        let stored: Option<String> = backend
            .load_entry(VERIFIED_BUNDLE_KEY, VERIFIED_BUNDLE_KIND)
            .await
            .unwrap();
        assert_eq!(stored, Some(bundle_fingerprint(DID, &[k0]).unwrap()));
    }

    #[tokio::test]
    async fn boot_refuses_a_bundle_for_another_configured_did() {
        let k0 = secret(&format!("{DID}#key-0"));
        let document = Ok(document(&[(&k0.id, &k0)]));
        let backend = backend();
        let err = verify_bundle_at_boot(
            &binding(Some("did:web:other.example.com"), &document, &backend),
            &[k0],
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("did:web:other.example.com"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn boot_refuses_a_mismatching_bundle_even_if_an_earlier_one_was_verified() {
        // A cached bundle that does not match is refused, not used as a
        // fallback: the check does not depend on where the bundle came from.
        let published = secret(&format!("{DID}#key-0"));
        let document = Ok(document(&[(&published.id, &published)]));
        let backend = backend();
        verify_bundle_at_boot(&binding(Some(DID), &document, &backend), &[published])
            .await
            .unwrap();
        let planted = secret(&format!("{DID}#key-0"));
        let err = verify_bundle_at_boot(&binding(Some(DID), &document, &backend), &[planted])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    #[tokio::test]
    async fn boot_without_a_document_accepts_only_a_bundle_verified_before() {
        let k0 = secret(&format!("{DID}#key-0"));
        let resolved = Ok(document(&[(&k0.id, &k0)]));
        let unresolved = Err("network timeout".to_string());
        let backend = backend();

        // Never verified: refused.
        let err = verify_bundle_at_boot(
            &binding(Some(DID), &unresolved, &backend),
            std::slice::from_ref(&k0),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("could not be resolved"), "{err}");

        // Verified at an earlier boot: accepted.
        verify_bundle_at_boot(
            &binding(Some(DID), &resolved, &backend),
            std::slice::from_ref(&k0),
        )
        .await
        .unwrap();
        verify_bundle_at_boot(&binding(Some(DID), &unresolved, &backend), &[k0])
            .await
            .unwrap();

        // Another bundle: refused.
        let other = secret(&format!("{DID}#key-0"));
        assert!(
            verify_bundle_at_boot(&binding(Some(DID), &unresolved, &backend), &[other])
                .await
                .is_err()
        );
    }

    #[cfg(feature = "vta")]
    #[test]
    fn refresh_refuses_without_a_document() {
        let k0 = secret(&format!("{DID}#key-0"));
        let err = verify_bundle_on_refresh(DID, DID, Err("timeout".into()), &[k0]).unwrap_err();
        assert!(err.contains("could not be resolved"), "{err}");
    }
}
