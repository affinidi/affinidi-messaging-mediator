//! The mediator's own TSP identity.
//!
//! For TSP **Direct** delivery the mediator is a blind store-and-forward and
//! needs no keys. To act as a **routed relay hop**, though, it must unpack a
//! `Routed` message *sealed to it* (its X25519 decryption key) and re-seal the
//! onward message as the sender (its Ed25519 signing + X25519 encryption keys).
//!
//! The mediator already has a DID and operating secrets (the same ones it uses
//! to decrypt inbound DIDComm). Its TSP identity is simply those keys viewed
//! through a TSP lens: the Ed25519 key from `authentication` and the X25519 key
//! from `keyAgreement`. No new key management — we derive it on first use from
//! the configured DID document + secrets resolver.
//!
//! **Post-quantum** (`post-quantum` with `tsp`): where the document also
//! publishes an ML-DSA-65 key under `authentication` or an `MLKEM768-X25519`
//! key under `keyAgreement`, and the operating secrets hold its private half,
//! the identity carries it too. The mediator has no posture setting of its
//! own: it follows its DID's effective posture (`vta/dids/_shared/0.5` §21),
//! and under `pq` refuses classical or unencrypted TSP. Holding no
//! post-quantum key and not `pq`, every TSP path is exactly what it was before
//! post-quantum TSP existed (see [`MediatorTspIdentity::pq_active`]).

use crate::error_codes;
use affinidi_did_common::document::DocumentExt;
use affinidi_did_common::posture::CryptoPosture;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_mediator_common::errors::MediatorError;
use affinidi_secrets_resolver::{SecretsResolver, secrets::KeyType};

/// The mediator's TSP keys, derived from its DID document + operating secrets.
pub struct MediatorTspIdentity {
    /// The mediator's VID — its configured DID.
    pub vid: String,
    /// Ed25519 signing private key (from `authentication`).
    pub signing_key: [u8; 32],
    /// X25519 decryption/encryption private key (from `keyAgreement`).
    pub decryption_key: [u8; 32],
    /// The DID's *effective* posture, as `crypto_posture` reads its document:
    /// a declaration is capped at the keys it actually publishes.
    pub posture: CryptoPosture,
    /// The ML-DSA-65 seed of the first such key under `authentication` whose
    /// private half the mediator holds.
    #[cfg(all(feature = "tsp", feature = "post-quantum"))]
    pub ml_dsa_65_seed: Option<[u8; 32]>,
    /// The seed of the first `MLKEM768-X25519` key under `keyAgreement` whose
    /// private half the mediator holds.
    #[cfg(all(feature = "tsp", feature = "post-quantum"))]
    pub hybrid_decryption_key: Option<[u8; 32]>,
}

/// The private keys are wiped when the identity is dropped: after a VTA
/// refresh it is derived again (`OwnIdentity::reset`), and the superseded
/// copy should not outlive its last user.
impl Drop for MediatorTspIdentity {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.signing_key.zeroize();
        self.decryption_key.zeroize();
        #[cfg(all(feature = "tsp", feature = "post-quantum"))]
        {
            if let Some(seed) = &mut self.ml_dsa_65_seed {
                seed.zeroize();
            }
            if let Some(key) = &mut self.hybrid_decryption_key {
                key.zeroize();
            }
        }
    }
}

impl MediatorTspIdentity {
    /// Derive the mediator's TSP identity from its DID document and operating
    /// secrets. Fails with a config error if the DID can't be resolved or its
    /// document lacks an Ed25519 authentication / X25519 keyAgreement key whose
    /// private half the mediator holds.
    pub(crate) async fn derive(
        did: &str,
        did_resolver: &DIDCacheClient,
        secrets: &impl SecretsResolver,
    ) -> Result<Self, MediatorError> {
        let doc = did_resolver
            .resolve(did)
            .await
            .map_err(|e| {
                MediatorError::ConfigError(
                    error_codes::CONFIG_ERROR,
                    "NA".into(),
                    format!("couldn't resolve mediator DID {did} to derive its TSP identity: {e}"),
                )
            })?
            .doc;

        let signing_key =
            first_private_key(doc.find_authentication(None), secrets, KeyType::Ed25519)
                .await
                .ok_or_else(|| {
                    MediatorError::ConfigError(
                        error_codes::CONFIG_ERROR,
                        "NA".into(),
                        format!(
                            "mediator DID {did} has no Ed25519 authentication key for TSP relay"
                        ),
                    )
                })?;
        let decryption_key =
            first_private_key(doc.find_key_agreement(None), secrets, KeyType::X25519)
                .await
                .ok_or_else(|| {
                    MediatorError::ConfigError(
                        error_codes::CONFIG_ERROR,
                        "NA".into(),
                        format!("mediator DID {did} has no X25519 keyAgreement key for TSP relay"),
                    )
                })?;

        let posture = affinidi_did_common::posture::crypto_posture(&doc).effective;

        // The keys the document lists are the active ones: a retired key is
        // gone from it, so it is never loaded, and so never tried (§10.3).
        #[cfg(all(feature = "tsp", feature = "post-quantum"))]
        let ml_dsa_65_seed =
            first_private_key(doc.find_authentication(None), secrets, KeyType::MlDsa65).await;
        #[cfg(all(feature = "tsp", feature = "post-quantum"))]
        let hybrid_decryption_key = first_private_key(
            doc.find_key_agreement(None),
            secrets,
            KeyType::MlKem768X25519,
        )
        .await;

        let identity = Self {
            vid: did.to_string(),
            signing_key,
            decryption_key,
            posture,
            #[cfg(all(feature = "tsp", feature = "post-quantum"))]
            ml_dsa_65_seed,
            #[cfg(all(feature = "tsp", feature = "post-quantum"))]
            hybrid_decryption_key,
        };
        if identity.require_pq() && !identity.holds_pq_keys() {
            tracing::warn!(
                "mediator DID {did} is pq but the mediator holds none of its post-quantum TSP \
                 secrets: every TSP message to or from the mediator will be refused"
            );
        }
        Ok(identity)
    }

    /// Whether the DID's effective posture is `pq`: post-quantum protection is
    /// required on every TSP message the mediator opens or seals.
    pub fn require_pq(&self) -> bool {
        matches!(self.posture, CryptoPosture::Pq)
    }

    /// Whether the mediator holds any post-quantum TSP key.
    pub fn holds_pq_keys(&self) -> bool {
        #[cfg(all(feature = "tsp", feature = "post-quantum"))]
        return self.ml_dsa_65_seed.is_some() || self.hybrid_decryption_key.is_some();
        #[cfg(not(all(feature = "tsp", feature = "post-quantum")))]
        false
    }

    /// Whether the post-quantum TSP paths apply. When false, the mediator opens
    /// and seals exactly as it did before post-quantum TSP: Ed25519 and X25519,
    /// through [`affinidi_tsp::ResolvedVid`].
    pub fn pq_active(&self) -> bool {
        self.holds_pq_keys() || self.require_pq()
    }
}

/// Opening and sealing TSP as the mediator, under its posture.
#[cfg(feature = "tsp")]
mod tsp_paths {
    use super::MediatorTspIdentity;
    use affinidi_did_common::posture::CryptoPosture;
    use affinidi_did_resolver_cache_sdk::DIDCacheClient;
    use affinidi_messaging_mediator_common::store::MediatorStore;
    use affinidi_tsp::message::direct::{
        self, DecryptionKey, EncryptionKey, OpenedWith, PackedMessage, SigningKey, UnpackedMessage,
        VerifyingKey,
    };
    use affinidi_tsp::message::routed;
    use affinidi_tsp::vid::VidKeys;
    use affinidi_tsp::{DidVidResolver, MessageType, TspError, VidResolver};

    /// Why the mediator could not open or seal a TSP message.
    #[derive(Debug)]
    pub enum TspPathError {
        /// The peer's DID did not resolve, or publishes no usable key.
        Resolve(TspError),
        /// The sender's document, as resolved, publishes no key of the scheme
        /// the message is signed with: answered as [`Self::Resolve`], and a
        /// reason to re-resolve a sender whose keys may have just changed.
        NoKeyForScheme(TspError),
        /// The message would not open, or would not seal.
        Crypto(TspError),
    }

    impl std::fmt::Display for TspPathError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Resolve(e) | Self::NoKeyForScheme(e) | Self::Crypto(e) => e.fmt(f),
            }
        }
    }

    /// A resolver for `did`'s keys, once its document is looked up (see
    /// [`crate::lookups`]).
    async fn looked_up(
        resolver: &DIDCacheClient,
        did: &str,
    ) -> Result<DidVidResolver, TspPathError> {
        match crate::lookups::document(resolver, did).await {
            Ok(_) => Ok(DidVidResolver::new(resolver.clone())),
            Err(e) => Err(TspPathError::Resolve(TspError::DidResolution(e))),
        }
    }

    /// When [`MediatorTspIdentity::open_gated`] may re-resolve the sender's
    /// DID. Named variants rather than an optional store, so no caller skips
    /// the account check by leaving an argument out.
    #[derive(Clone, Copy)]
    enum RefreshGate<'a> {
        /// A sender the caller already trusts (the mediator's own VTA).
        TrustedSender,
        /// Only a sender with an account in this store.
        Account(&'a dyn MediatorStore),
    }

    impl MediatorTspIdentity {
        /// The mediator's active decryption keys, in the order §10.3 tries
        /// them: the hybrid first, then X25519.
        pub fn decryption_keys(&self) -> Vec<DecryptionKey<'_>> {
            #[allow(unused_mut)]
            let mut keys = Vec::with_capacity(2);
            #[cfg(feature = "post-quantum")]
            if let Some(k) = &self.hybrid_decryption_key {
                keys.push(DecryptionKey::MlKem768X25519(k));
            }
            keys.push(DecryptionKey::X25519(&self.decryption_key));
            keys
        }

        fn ml_dsa_65_seed(&self) -> Option<&[u8; 32]> {
            #[cfg(feature = "post-quantum")]
            return self.ml_dsa_65_seed.as_ref();
            #[cfg(not(feature = "post-quantum"))]
            None
        }

        /// Open `raw`, a TSP message addressed to the mediator from
        /// `sender_did`, returning which key opened it.
        ///
        /// Not [`Self::pq_active`]: the mediator's X25519 key and the sender's
        /// Ed25519 key, through `ResolvedVid`, as before post-quantum TSP —
        /// unless the message is ML-DSA-signed, which that path cannot verify.
        /// Otherwise: the scheme the signature names, the sender's key of that
        /// scheme, then every active key hybrid-first, and under `pq` neither an
        /// Ed25519 signature nor a classical or unencrypted message.
        ///
        /// A signature that does not verify under the sender's cached keys may
        /// be a key rotation the cache has not seen: the sender's DID is
        /// re-resolved once (bounded, see `crate::did_refresh`) and, if its
        /// document changed, the message opened again. For a sender the
        /// caller already trusts (the mediator's own VTA); a message from a
        /// client goes through [`Self::open_from_client`].
        pub async fn open(
            &self,
            did_resolver: &DIDCacheClient,
            raw: &[u8],
            sender_did: &str,
        ) -> Result<(UnpackedMessage, OpenedWith), TspPathError> {
            self.open_gated(did_resolver, raw, sender_did, RefreshGate::TrustedSender)
                .await
        }

        /// [`Self::open`] for a message from a client: the sender's DID is
        /// re-resolved only when it has an account in `accounts`, so a sender
        /// naming a DID of its choosing costs no more fetches than before.
        pub async fn open_from_client(
            &self,
            did_resolver: &DIDCacheClient,
            raw: &[u8],
            sender_did: &str,
            accounts: &dyn MediatorStore,
        ) -> Result<(UnpackedMessage, OpenedWith), TspPathError> {
            self.open_gated(
                did_resolver,
                raw,
                sender_did,
                RefreshGate::Account(accounts),
            )
            .await
        }

        async fn open_gated(
            &self,
            did_resolver: &DIDCacheClient,
            raw: &[u8],
            sender_did: &str,
            gate: RefreshGate<'_>,
        ) -> Result<(UnpackedMessage, OpenedWith), TspPathError> {
            let first = self.open_once(did_resolver, raw, sender_did).await;
            let Err(e) = &first else {
                return first;
            };
            // A signature that does not verify, or one of a scheme the cached
            // document publishes no key for (a sender that has just added
            // its ML-DSA-65 key), both say the cached document may be stale.
            let stale = matches!(
                e,
                TspPathError::Crypto(TspError::Verification(_)) | TspPathError::NoKeyForScheme(_)
            );
            if !stale {
                return first;
            }
            // The gate is checked on the DID that is re-resolved, and the
            // scope opened for that DID alone.
            let known = match gate {
                RefreshGate::TrustedSender => true,
                RefreshGate::Account(store) => {
                    crate::did_refresh::has_account(store, sender_did).await
                }
            };
            if known
                && crate::did_refresh::with_refresh(
                    sender_did,
                    crate::did_refresh::refresh_if_stale(did_resolver, sender_did),
                )
                .await
            {
                tracing::debug!(
                    "TSP sender's cached document did not open the message ({e}); retrying"
                );
                self.open_once(did_resolver, raw, sender_did).await
            } else {
                first
            }
        }

        async fn open_once(
            &self,
            did_resolver: &DIDCacheClient,
            raw: &[u8],
            sender_did: &str,
        ) -> Result<(UnpackedMessage, OpenedWith), TspPathError> {
            let resolver = looked_up(did_resolver, sender_did).await?;
            let scheme = direct::signature_scheme(raw).map_err(TspPathError::Crypto)?;
            if !self.pq_active() && scheme == direct::SignatureScheme::Ed25519 {
                let sender = resolver
                    .resolve_did(sender_did)
                    .await
                    .map_err(TspPathError::Resolve)?;
                // While the sender replaces its key, its document lists more
                // than `signing_key`, the first.
                let listed = resolver.ed25519_keys(sender_did);
                let mut keys = vec![VerifyingKey::Ed25519(&sender.signing_key)];
                keys.extend(
                    listed
                        .iter()
                        .filter(|key| **key != sender.signing_key)
                        .map(VerifyingKey::Ed25519),
                );
                return direct::unpack_signed_by_any(
                    raw,
                    &[DecryptionKey::X25519(&self.decryption_key)],
                    &keys,
                    false,
                )
                .map(|(m, _)| (m, OpenedWith::X25519 { index: 0 }))
                .map_err(TspPathError::Crypto);
            }
            let sender = resolver
                .vid_keys(sender_did)
                .await
                .map_err(TspPathError::Resolve)?;
            self.open_from(raw, &sender)
        }

        /// [`Self::open`]'s post-quantum path, for a sender already resolved.
        pub fn open_from(
            &self,
            raw: &[u8],
            sender: &VidKeys,
        ) -> Result<(UnpackedMessage, OpenedWith), TspPathError> {
            let scheme = direct::signature_scheme(raw).map_err(TspPathError::Crypto)?;
            let keys = sender.verifying_keys(scheme);
            if keys.is_empty() {
                return Err(TspPathError::NoKeyForScheme(TspError::DidResolution(
                    format!(
                        "{} publishes no {scheme:?} key under authentication",
                        sender.id
                    ),
                )));
            }
            direct::unpack_signed_by_any(raw, &self.decryption_keys(), &keys, self.require_pq())
                .map_err(TspPathError::Crypto)
        }

        /// Seal `payload` from the mediator to `recipient_did`.
        ///
        /// `require_pq` adds a requirement for this one message: a reply to a
        /// message that was opened with the hybrid key is sealed under the
        /// hybrid too (§10.3), never downgraded to X25519.
        ///
        /// Not [`Self::pq_active`], and nothing required: Ed25519 and X25519
        /// through `ResolvedVid`, as before post-quantum TSP. Otherwise the
        /// recipient's own key choice (`tsp_encryption_key`), the signer
        /// `sender_signing_key` chooses for the recipient's posture, and a
        /// refusal rather than a classical seal or signature whenever the
        /// mediator, the recipient or this message requires `pq`.
        pub async fn seal(
            &self,
            did_resolver: &DIDCacheClient,
            recipient_did: &str,
            payload: &[u8],
            message_type: MessageType,
            require_pq: bool,
        ) -> Result<PackedMessage, TspPathError> {
            let resolver = looked_up(did_resolver, recipient_did).await?;
            if !self.pq_active() && !require_pq {
                let recipient = resolver
                    .resolve_did(recipient_did)
                    .await
                    .map_err(TspPathError::Resolve)?;
                return direct::pack(
                    payload,
                    message_type,
                    &self.vid,
                    recipient_did,
                    &self.signing_key,
                    &recipient.encryption_key,
                )
                .map_err(TspPathError::Crypto);
            }

            let recipient = resolver
                .vid_keys(recipient_did)
                .await
                .map_err(TspPathError::Resolve)?;
            self.seal_to(&recipient, payload, message_type, require_pq)
        }

        /// [`Self::seal`]'s post-quantum path, for a recipient already resolved.
        pub fn seal_to(
            &self,
            recipient: &VidKeys,
            payload: &[u8],
            message_type: MessageType,
            require_pq: bool,
        ) -> Result<PackedMessage, TspPathError> {
            let recipient_did = recipient.id.as_str();
            match self.keys_for(recipient, require_pq)? {
                (SigningKey::Ed25519(sk), EncryptionKey::X25519(pk)) => {
                    direct::pack(payload, message_type, &self.vid, recipient_did, sk, pk)
                }
                (signer, key) => direct::pack_with_keys(
                    payload,
                    message_type,
                    &self.vid,
                    recipient_did,
                    signer,
                    key,
                ),
            }
            .map_err(TspPathError::Crypto)
        }

        /// Re-seal a routed layer from the mediator to `next_hop_did`, the
        /// next hop on `remaining_route`, as a relay hop.
        ///
        /// Not [`Self::pq_active`]: Ed25519 and X25519 through `ResolvedVid`,
        /// as before post-quantum TSP. Otherwise the keys [`Self::seal_to`]
        /// would choose for the hop, through `pack_routed_with_keys`, so a hop
        /// that publishes an `MLKEM768-X25519` key gets the layer sealed to it
        /// and a `pq` mediator relays rather than refusing.
        pub async fn seal_routed(
            &self,
            did_resolver: &DIDCacheClient,
            inner: &[u8],
            remaining_route: &[String],
            next_hop_did: &str,
        ) -> Result<PackedMessage, TspPathError> {
            let resolver = looked_up(did_resolver, next_hop_did).await?;
            if !self.pq_active() {
                let hop = resolver
                    .resolve_did(next_hop_did)
                    .await
                    .map_err(TspPathError::Resolve)?;
                return routed::pack_routed(
                    inner,
                    remaining_route,
                    &self.vid,
                    next_hop_did,
                    &self.signing_key,
                    &hop.encryption_key,
                )
                .map_err(TspPathError::Crypto);
            }
            let hop = resolver
                .vid_keys(next_hop_did)
                .await
                .map_err(TspPathError::Resolve)?;
            self.seal_routed_to(&hop, inner, remaining_route)
        }

        /// [`Self::seal_routed`]'s post-quantum path, for a hop already
        /// resolved.
        pub fn seal_routed_to(
            &self,
            hop: &VidKeys,
            inner: &[u8],
            remaining_route: &[String],
        ) -> Result<PackedMessage, TspPathError> {
            let (signer, key) = self.keys_for(hop, false)?;
            routed::pack_routed_with_keys(
                inner,
                remaining_route,
                &self.vid,
                hop.id.as_str(),
                signer,
                key,
            )
            .map_err(TspPathError::Crypto)
        }

        /// The signing key and the encryption key to seal to `recipient` with:
        /// the recipient's own key choice (`tsp_encryption_key`), the signer
        /// `sender_signing_key` chooses for its posture, and a refusal rather
        /// than a classical seal or signature whenever the mediator, the
        /// recipient or this message requires `pq`.
        fn keys_for<'a>(
            &'a self,
            recipient: &'a VidKeys,
            require_pq: bool,
        ) -> Result<(SigningKey<'a>, EncryptionKey<'a>), TspPathError> {
            let recipient_did = recipient.id.as_str();
            let require_pq =
                require_pq || self.require_pq() || matches!(recipient.posture, CryptoPosture::Pq);
            let Some(published) = recipient.encryption_key.as_ref() else {
                return Err(TspPathError::Resolve(TspError::DidResolution(format!(
                    "{recipient_did} publishes no TSP encryption key"
                ))));
            };
            if require_pq && !published.is_post_quantum() {
                return Err(TspPathError::Crypto(TspError::PqRequired(format!(
                    "{recipient_did} publishes no MLKEM768-X25519 key, and a post-quantum \
                     key is required"
                ))));
            }
            let signer = affinidi_tsp::vid::sender_signing_key(
                recipient.posture,
                Some(&self.signing_key),
                self.ml_dsa_65_seed(),
            )
            .map_err(TspPathError::Crypto)?;
            if require_pq && matches!(signer, SigningKey::Ed25519(_)) {
                return Err(TspPathError::Crypto(TspError::PqRequired(
                    "the mediator holds no ML-DSA-65 key, and a post-quantum signature is \
                     required"
                        .into(),
                )));
            }
            Ok((signer, published.as_encryption_key()))
        }
    }
}
#[cfg(feature = "tsp")]
pub use tsp_paths::TspPathError;

/// First verification-method `kid` whose secret is of `want` type, as a raw
/// 32-byte private key.
async fn first_private_key(
    kids: Vec<&str>,
    secrets: &impl SecretsResolver,
    want: KeyType,
) -> Option<[u8; 32]> {
    for kid in kids {
        if let Some(secret) = secrets.get_secret(kid).await
            && secret.get_key_type() == want
            && let Ok(bytes) = <[u8; 32]>::try_from(secret.get_private_bytes())
        {
            return Some(bytes);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;
    use affinidi_secrets_resolver::{ThreadedSecretsResolver, secrets::Secret};

    /// `derive` extracts the Ed25519 key from `authentication` and the X25519 key
    /// from `keyAgreement`, keyed by the document's published verification-method
    /// ids. Uses a `did:key` (resolved locally) and secrets keyed under its actual
    /// kids — proving the extraction picks the right key per relationship + type.
    #[tokio::test]
    async fn derive_extracts_signing_and_decryption_keys() {
        const DID_KEY: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let doc = resolver.resolve(DID_KEY).await.unwrap().doc;
        let auth_kid = doc
            .find_authentication(None)
            .first()
            .copied()
            .expect("did:key publishes an authentication key")
            .to_string();
        let ka_kid = doc
            .find_key_agreement(None)
            .first()
            .copied()
            .expect("did:key publishes a keyAgreement key")
            .to_string();

        let ed = Secret::generate_ed25519(Some(&auth_kid), Some(&[3u8; 32]));
        let x = Secret::generate_x25519(Some(&ka_kid), Some(&[5u8; 32])).unwrap();
        let expected_signing: [u8; 32] = ed.get_private_bytes().try_into().unwrap();
        let expected_decryption: [u8; 32] = x.get_private_bytes().try_into().unwrap();

        let (secrets, _h) = ThreadedSecretsResolver::new(None).await;
        secrets.insert_vec(&[ed, x]).await;

        let identity = MediatorTspIdentity::derive(DID_KEY, &resolver, &secrets)
            .await
            .expect("derive the mediator TSP identity");

        assert_eq!(identity.vid, DID_KEY);
        assert_eq!(
            identity.signing_key, expected_signing,
            "Ed25519 from authentication"
        );
        assert_eq!(
            identity.decryption_key, expected_decryption,
            "X25519 from keyAgreement"
        );
    }

    /// A document whose keys the mediator doesn't hold yields a clear config error.
    #[tokio::test]
    async fn derive_errors_when_secrets_missing() {
        const DID_KEY: &str = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let (secrets, _h) = ThreadedSecretsResolver::new(None).await;

        assert!(
            MediatorTspIdentity::derive(DID_KEY, &resolver, &secrets)
                .await
                .is_err(),
            "no operating secrets → derivation fails"
        );
    }
}

/// The post-quantum TSP paths, against documents built here: a classical peer,
/// a hybrid peer and a `pq` mediator.
#[cfg(all(test, feature = "tsp", feature = "post-quantum"))]
mod pq_tests {
    use super::*;
    use affinidi_secrets_resolver::secrets::Secret;
    use affinidi_tsp::message::direct::{self, DecryptionKey, OpenedWith, SignatureScheme};
    use affinidi_tsp::vid::{VidKeys, vid_keys};
    use affinidi_tsp::{MessageType, TspError};

    /// One party's keys, private halves included.
    struct Party {
        did: &'static str,
        ed: Secret,
        x: Secret,
        ml_dsa: Option<Secret>,
        hybrid: Option<Secret>,
    }

    impl Party {
        fn new(did: &'static str, seed: u8, pq: bool) -> Self {
            Self {
                did,
                ed: Secret::generate_ed25519(Some(&format!("{did}#ed")), Some(&[seed; 32])),
                x: Secret::generate_x25519(Some(&format!("{did}#x")), Some(&[seed + 1; 32]))
                    .unwrap(),
                ml_dsa: pq.then(|| {
                    Secret::generate_ml_dsa_65(Some(&format!("{did}#mldsa")), Some(&[seed + 2; 32]))
                }),
                hybrid: pq.then(|| {
                    Secret::generate_mlkem768_x25519(
                        Some(&format!("{did}#hyb")),
                        Some(&[seed + 3; 32]),
                    )
                }),
            }
        }

        /// Its DID document, declaring `posture` (none for classical).
        fn doc(&self, posture: Option<&str>) -> affinidi_did_common::Document {
            let vm = |s: &Secret, frag: &str| {
                serde_json::json!({
                    "id": format!("{}#{frag}", self.did),
                    "type": "Multikey",
                    "controller": self.did,
                    "publicKeyMultibase": s.get_public_keymultibase().unwrap(),
                })
            };
            let mut vms = vec![vm(&self.ed, "ed"), vm(&self.x, "x")];
            let mut auth = vec![format!("{}#ed", self.did)];
            let mut ka = vec![format!("{}#x", self.did)];
            let mut service = serde_json::json!({
                "id": format!("{}#tsp", self.did),
                "type": affinidi_tsp::TSP_SERVICE_TYPE,
                "serviceEndpoint": "https://example.org/tsp",
            });
            if let Some(m) = &self.ml_dsa {
                vms.push(vm(m, "mldsa"));
                auth.push(format!("{}#mldsa", self.did));
            }
            if let Some(h) = &self.hybrid {
                vms.push(vm(h, "hyb"));
                ka.push(format!("{}#hyb", self.did));
                service["encryptionKey"] = serde_json::json!("#hyb");
            }
            let mut doc = serde_json::json!({
                "id": self.did,
                "verificationMethod": vms,
                "authentication": auth,
                "keyAgreement": ka,
                "service": [service],
            });
            if let Some(p) = posture {
                doc["cryptoPosture"] = serde_json::json!(p);
                doc["keyRoles"] = serde_json::json!({});
            }
            serde_json::from_value(doc).expect("document parses")
        }

        fn keys(&self, posture: Option<&str>) -> VidKeys {
            vid_keys(self.did, &self.doc(posture)).expect("keys read")
        }

        /// The mediator's identity for this party, as `derive` would build it.
        fn identity(&self, posture: Option<&str>) -> MediatorTspIdentity {
            let raw = |s: &Secret| <[u8; 32]>::try_from(s.get_private_bytes()).unwrap();
            MediatorTspIdentity {
                vid: self.did.to_string(),
                signing_key: raw(&self.ed),
                decryption_key: raw(&self.x),
                posture: affinidi_did_common::posture::crypto_posture(&self.doc(posture)).effective,
                ml_dsa_65_seed: self.ml_dsa.as_ref().map(raw),
                hybrid_decryption_key: self.hybrid.as_ref().map(raw),
            }
        }
    }

    fn private(s: &Secret) -> [u8; 32] {
        <[u8; 32]>::try_from(s.get_private_bytes()).unwrap()
    }

    #[test]
    fn the_declared_postures_are_effective() {
        let m = Party::new("did:web:mediator.example", 10, true);
        assert_eq!(m.identity(Some("hybrid")).posture, CryptoPosture::Hybrid);
        assert_eq!(m.identity(Some("pq")).posture, CryptoPosture::Pq);
        // Declared hybrid without the keys is capped at classical.
        let c = Party::new("did:web:classical.example", 40, false);
        assert_eq!(c.identity(Some("hybrid")).posture, CryptoPosture::Classical);
    }

    #[test]
    fn holding_no_pq_key_keeps_the_classical_paths() {
        let classical = Party::new("did:web:mediator.example", 10, false).identity(None);
        assert!(!classical.pq_active());
        assert_eq!(classical.decryption_keys().len(), 1);
    }

    #[test]
    fn a_classical_peer_gets_ed25519_and_x25519() {
        // A post-quantum mediator, a classical peer: nothing post-quantum to
        // use, so the message is the classical one, and opens classically.
        let m = Party::new("did:web:mediator.example", 10, true);
        let peer = Party::new("did:web:classical.example", 40, false);
        let packed = m
            .identity(Some("hybrid"))
            .seal_to(&peer.keys(None), b"hi", MessageType::Direct, false)
            .expect("seals");
        assert_eq!(
            direct::signature_scheme(&packed.bytes).unwrap(),
            SignatureScheme::Ed25519
        );
        let ed_pub: [u8; 32] = m.ed.get_public_bytes().try_into().unwrap();
        let opened = direct::unpack(&packed.bytes, &private(&peer.x), &ed_pub).expect("opens");
        assert_eq!(opened.payload, b"hi");
    }

    #[test]
    fn a_hybrid_peer_gets_ml_dsa_65_and_the_hybrid_kem() {
        let m = Party::new("did:web:mediator.example", 10, true);
        let peer = Party::new("did:web:hybrid.example", 40, true);
        let packed = m
            .identity(Some("hybrid"))
            .seal_to(
                &peer.keys(Some("hybrid")),
                b"hi",
                MessageType::Direct,
                false,
            )
            .expect("seals");
        assert_eq!(
            direct::signature_scheme(&packed.bytes).unwrap(),
            SignatureScheme::MlDsa65
        );
        let mediator = m.keys(Some("hybrid"));
        let (msg, opened) = direct::unpack_trying(
            &packed.bytes,
            &[
                DecryptionKey::MlKem768X25519(&private(peer.hybrid.as_ref().unwrap())),
                DecryptionKey::X25519(&private(&peer.x)),
            ],
            mediator.verifying_key(SignatureScheme::MlDsa65).unwrap(),
            true,
        )
        .expect("the peer opens it with its hybrid key");
        assert_eq!(msg.payload, b"hi");
        assert_eq!(opened, OpenedWith::MlKem768X25519 { index: 0 });
    }

    /// Inbound TSP from a client: a sender whose key rotated after the
    /// mediator cached its document is re-resolved only when that sender (the
    /// DID re-resolved) has an account here.
    #[cfg(feature = "memory-backend")]
    #[tokio::test]
    async fn a_client_s_rotated_key_is_re_resolved_only_for_an_account() {
        use crate::did_refresh::tests::SwappableWeb;
        use affinidi_messaging_mediator_common::did_identity::did_hash;
        use affinidi_messaging_mediator_common::store::MediatorStoreExt;
        use affinidi_messaging_sdk::protocols::mediator::acls::MediatorACLSet;

        let m = Party::new("did:web:mediator.inbound-refresh.example", 10, false);
        let peer = "did:web:client.inbound-refresh.example";
        let (old, new) = (Party::new(peer, 40, false), Party::new(peer, 60, false));
        let web = SwappableWeb::default();
        web.set(serde_json::to_value(old.doc(None)).unwrap());
        let client = web.client().await;
        client.resolve(peer).await.unwrap();
        web.set(serde_json::to_value(new.doc(None)).unwrap());
        let packed = new
            .identity(None)
            .seal_to(&m.keys(None), b"hi", MessageType::Direct, false)
            .unwrap();
        let mediator = m.identity(None);

        let store = crate::store::MemoryStore::new();
        store
            .account_add(
                &did_hash("did:web:someone-else.example"),
                &MediatorACLSet::from_string_ruleset("ALLOW_ALL").unwrap(),
                None,
            )
            .await
            .unwrap();
        let calls = web.calls();
        assert!(
            mediator
                .open_from_client(&client, &packed.bytes, peer, &store)
                .await
                .is_err()
        );
        assert_eq!(web.calls(), calls, "no account for the sender: no fetch");

        store
            .account_add(
                &did_hash(peer),
                &MediatorACLSet::from_string_ruleset("ALLOW_ALL").unwrap(),
                None,
            )
            .await
            .unwrap();
        let (msg, _) = mediator
            .open_from_client(&client, &packed.bytes, peer, &store)
            .await
            .expect("an account's rotated key opens first time");
        assert_eq!(msg.payload, b"hi");
        assert_eq!(web.calls(), calls + 1, "one forced re-resolution");
    }

    /// While a sender replaces its signing key, its document lists the old key
    /// first and the new one after it. What either signs is opened, without
    /// another look-up, and the old one's no longer once it is not listed.
    #[cfg(feature = "memory-backend")]
    #[tokio::test]
    async fn a_message_signed_with_the_second_listed_key_opens() {
        use crate::did_refresh::tests::SwappableWeb;

        for (pq, posture, peer) in [
            (false, None, "did:web:client.second-key.example"),
            (true, Some("hybrid"), "did:web:client.second-pq-key.example"),
        ] {
            let m = Party::new("did:web:mediator.second-key.example", 10, pq);
            let (old, new) = (Party::new(peer, 40, pq), Party::new(peer, 60, pq));
            let mut both = serde_json::to_value(old.doc(posture)).unwrap();
            for (frag, key) in [("ed2", Some(&new.ed)), ("mldsa2", new.ml_dsa.as_ref())] {
                let Some(key) = key else { continue };
                let id = format!("{peer}#{frag}");
                both["verificationMethod"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({
                        "id": id, "type": "Multikey", "controller": peer,
                        "publicKeyMultibase": key.get_public_keymultibase().unwrap(),
                    }));
                both["authentication"]
                    .as_array_mut()
                    .unwrap()
                    .push(id.into());
            }
            let from = |party: &Party| {
                party
                    .identity(posture)
                    .seal_to(&m.keys(posture), b"hi", MessageType::Direct, false)
                    .unwrap()
                    .bytes
            };
            let mediator = m.identity(posture);
            let web = SwappableWeb::default();
            web.set(both);
            let client = web.client().await;
            for party in [&old, &new] {
                let (msg, _) = mediator
                    .open(&client, &from(party), peer)
                    .await
                    .expect("a listed key");
                assert_eq!(msg.payload, b"hi");
            }
            assert_eq!(web.calls(), 1, "no further look-up");

            web.set(serde_json::to_value(new.doc(posture)).unwrap());
            let client = web.client().await;
            let opened = mediator.open(&client, &from(&new), peer).await;
            assert!(opened.is_ok());
            let refused = mediator.open(&client, &from(&old), peer).await;
            assert!(refused.is_err(), "retired");
        }
    }

    /// A sender that has just gone hybrid signs with the ML-DSA-65 key its
    /// new document publishes, while the mediator still holds the classical
    /// document: the missing key is a reason to re-resolve, as a signature
    /// that does not verify is, and the message opens first time.
    #[cfg(feature = "memory-backend")]
    #[tokio::test]
    async fn a_sender_s_new_ml_dsa_key_is_re_resolved() {
        use crate::did_refresh::tests::SwappableWeb;

        let m = Party::new("did:web:mediator.new-scheme.example", 10, true);
        let peer = "did:web:vta.new-scheme.example";
        let (classical, hybrid) = (Party::new(peer, 40, false), Party::new(peer, 40, true));
        let web = SwappableWeb::default();
        web.set(serde_json::to_value(classical.doc(None)).unwrap());
        let client = web.client().await;
        client.resolve(peer).await.unwrap();
        web.set(serde_json::to_value(hybrid.doc(Some("hybrid"))).unwrap());
        let packed = hybrid
            .identity(Some("hybrid"))
            .seal_to(&m.keys(Some("hybrid")), b"hi", MessageType::Direct, false)
            .unwrap();
        assert_eq!(
            direct::signature_scheme(&packed.bytes).unwrap(),
            SignatureScheme::MlDsa65
        );

        let calls = web.calls();
        let (msg, _) = m
            .identity(Some("hybrid"))
            .open(&client, &packed.bytes, peer)
            .await
            .expect("the new ML-DSA-65 key is found on re-resolution");
        assert_eq!(msg.payload, b"hi");
        assert_eq!(web.calls(), calls + 1, "one forced re-resolution");
    }

    #[test]
    fn a_hybrid_peer_s_message_opens_with_the_hybrid_key_and_says_so() {
        let m = Party::new("did:web:mediator.example", 10, true);
        let peer = Party::new("did:web:hybrid.example", 40, true);
        let packed = peer
            .identity(Some("hybrid"))
            .seal_to(&m.keys(Some("hybrid")), b"hi", MessageType::Direct, false)
            .unwrap();
        let (msg, opened) = m
            .identity(Some("hybrid"))
            .open_from(&packed.bytes, &peer.keys(Some("hybrid")))
            .expect("opens");
        assert_eq!(msg.payload, b"hi");
        assert!(opened.is_post_quantum());
    }

    #[test]
    fn a_pq_mediator_refuses_a_classical_message() {
        let m = Party::new("did:web:mediator.example", 10, true);
        let peer = Party::new("did:web:classical.example", 40, false);
        let x_pub: [u8; 32] = m.x.get_public_bytes().try_into().unwrap();
        let packed = direct::pack(
            b"hi",
            MessageType::Direct,
            peer.did,
            m.did,
            &private(&peer.ed),
            &x_pub,
        )
        .unwrap();
        let err = m
            .identity(Some("pq"))
            .open_from(&packed.bytes, &peer.keys(None))
            .unwrap_err();
        assert!(
            matches!(err, TspPathError::Crypto(TspError::PqRequired(_))),
            "{err}"
        );
    }

    #[test]
    fn a_pq_mediator_refuses_an_unencrypted_message() {
        let m = Party::new("did:web:mediator.example", 10, true);
        let peer = Party::new("did:web:classical.example", 40, false);
        let packed = affinidi_tsp::pack_signed_only(
            b"hi",
            MessageType::Direct,
            peer.did,
            m.did,
            &private(&peer.ed),
        )
        .unwrap();
        let err = m
            .identity(Some("pq"))
            .open_from(&packed.bytes, &peer.keys(None))
            .unwrap_err();
        assert!(
            matches!(err, TspPathError::Crypto(TspError::PqRequired(_))),
            "{err}"
        );
    }

    #[test]
    fn a_pq_mediator_will_not_seal_to_a_classical_peer() {
        let m = Party::new("did:web:mediator.example", 10, true);
        let peer = Party::new("did:web:classical.example", 40, false);
        let err = m
            .identity(Some("pq"))
            .seal_to(&peer.keys(None), b"hi", MessageType::Direct, false)
            .unwrap_err();
        assert!(
            matches!(err, TspPathError::Crypto(TspError::PqRequired(_))),
            "{err}"
        );
    }

    #[test]
    fn a_reply_to_a_hybrid_message_is_never_downgraded() {
        // Opened with the hybrid key (`require_pq` for this one message), the
        // reply cannot fall back to a peer's X25519 key.
        let m = Party::new("did:web:mediator.example", 10, true);
        let peer = Party::new("did:web:classical.example", 40, false);
        let err = m
            .identity(Some("hybrid"))
            .seal_to(&peer.keys(None), b"hi", MessageType::Direct, true)
            .unwrap_err();
        assert!(
            matches!(err, TspPathError::Crypto(TspError::PqRequired(_))),
            "{err}"
        );
    }

    #[test]
    fn a_pq_mediator_reseals_a_routed_layer_to_a_hybrid_hop() {
        let m = Party::new("did:web:mediator.example", 10, true);
        let hop = Party::new("did:web:hop.example", 40, true);
        let route = vec!["did:web:final.example".to_string()];
        // Any packed TSP message will do as the opaque inner.
        let inner = m
            .identity(Some("pq"))
            .seal_to(&hop.keys(Some("hybrid")), b"hi", MessageType::Direct, false)
            .unwrap()
            .bytes;
        let packed = m
            .identity(Some("pq"))
            .seal_routed_to(&hop.keys(Some("hybrid")), &inner, &route)
            .expect("seals");
        assert_eq!(
            direct::signature_scheme(&packed.bytes).unwrap(),
            SignatureScheme::MlDsa65
        );
        let mediator = m.keys(Some("pq"));
        let (msg, opened) = direct::unpack_trying(
            &packed.bytes,
            &[
                DecryptionKey::MlKem768X25519(&private(hop.hybrid.as_ref().unwrap())),
                DecryptionKey::X25519(&private(&hop.x)),
            ],
            mediator.verifying_key(SignatureScheme::MlDsa65).unwrap(),
            true,
        )
        .expect("the hop opens it with its hybrid key");
        assert_eq!(msg.message_type, MessageType::Routed);
        assert_eq!(opened, OpenedWith::MlKem768X25519 { index: 0 });
        let step = affinidi_tsp::message::routed::next_hop(&msg).expect("a route step");
        assert!(
            format!("{step:?}").contains("did:web:final.example"),
            "{step:?}"
        );
    }

    #[test]
    fn a_pq_mediator_will_not_reseal_to_a_classical_hop() {
        let m = Party::new("did:web:mediator.example", 10, true);
        let hop = Party::new("did:web:hop.example", 40, false);
        let route = vec!["did:web:final.example".to_string()];
        let err = m
            .identity(Some("pq"))
            .seal_routed_to(&hop.keys(None), b"inner", &route)
            .unwrap_err();
        assert!(
            matches!(err, TspPathError::Crypto(TspError::PqRequired(_))),
            "{err}"
        );
    }
}
