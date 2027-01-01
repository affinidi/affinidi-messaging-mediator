//! Post-quantum readiness, read from DID documents.
//!
//! Hybrid post-quantum DIDComm (an Affinidi extension of DIDComm v2.1) is
//! opt-in per DID: a party is reachable with a hybrid envelope
//! (`ECDH-ES+MLKEM{768,1024}+A256KW` / `ECDH-1PU+…`) when its DID document
//! lists an ML-KEM key under `keyAgreement` **and** a `DIDCommMessaging`
//! service accepts `didcomm/v2;env=pq-hybrid`. Either half alone leaves it on
//! classical DIDComm. Senders prefer ML-KEM-1024 (the CNSA 2.0 parameter set)
//! over ML-KEM-768 when a recipient publishes both.
//!
//! Everything here is **what a document advertises**: the keys it lists
//! (decoded and checked to be valid ML-KEM public keys) and the profile it
//! accepts. That is what a sender picks its envelope from, so it says how
//! messages *will* be encrypted to that DID. It does not show how they
//! *were*; that needs the mediator to report each message's envelope.
//! Likewise [`MediatorRelease`] reads the mediator's self-reported version:
//! advice for an operator, not proof.
//!
//! [`DidPqc::assess`] reads one document; [`DidPqc::readiness`] gives the
//! verdict; [`hybrid_between`] says what a message between two parties would
//! get; [`MediatorRelease`] says what a mediator release can do. Nothing here
//! talks to the network: [`MediatorConsole::pqc_of`](crate::MediatorConsole::pqc_of)
//! resolves the documents.

use affinidi_crypto::{ml_dsa, ml_kem};
use affinidi_did_common::document::DocumentExt;
use affinidi_did_common::key_negotiation::{advertises_pq_hybrid, select_ml_kem_key};
pub use affinidi_did_common::posture::CryptoPosture;
use affinidi_did_common::posture::{TspEncryptionKey, crypto_posture};
use affinidi_did_common::{Document, verification_method::VerificationRelationship};

/// The `accept` profile that opts a DIDComm endpoint in to hybrid envelopes.
pub use affinidi_did_common::key_negotiation::PQ_HYBRID_PROFILE;
/// An ML-KEM parameter set.
pub use ml_kem::ParameterSet as KemSet;

/// The first mediator release that opens hybrid ML-KEM-768 envelopes and
/// packs its own messages hybrid when the peer opts in.
pub const PQ_HYBRID_SINCE: (u64, u64, u64) = (0, 61, 0);
/// The first mediator release whose REST `/inbound` keeps a hybrid envelope's
/// per-recipient `pq_kid` and `ek` (earlier ones refuse it there; WebSocket
/// delivery is unaffected).
pub const PQ_REST_INBOUND_SINCE: (u64, u64, u64) = (0, 63, 0);
/// The first mediator release that opens, packs and prefers ML-KEM-1024.
pub const ML_KEM_1024_SINCE: (u64, u64, u64) = (0, 64, 0);

/// What one DID document publishes for post-quantum cryptography.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DidPqc {
    /// The DID assessed.
    pub did: String,
    /// The ML-KEM-1024 `keyAgreement` key, by id.
    pub ml_kem_1024: Option<String>,
    /// The ML-KEM-768 `keyAgreement` key, by id.
    pub ml_kem_768: Option<String>,
    /// Whether a `DIDCommMessaging` service accepts [`PQ_HYBRID_PROFILE`].
    pub accepts_hybrid: bool,
    /// Whether it has any classical `keyAgreement` key (the hybrid envelope
    /// pairs ML-KEM with X25519, so it needs one too).
    pub classical_key_agreement: bool,
    /// Its ML-DSA signing keys (authentication or assertion), as
    /// `(id, parameter set)`.
    pub ml_dsa: Vec<(String, ml_dsa::ParameterSet)>,
    /// Its effective cryptographic posture (`vta/dids/_shared/0.5` §21): the
    /// declaration capped at what the document publishes. `None` only before
    /// [`DidPqc::assess`].
    pub posture: Option<CryptoPosture>,
    /// Whether a sender seals TSP to it under the `MLKEM768-X25519` hybrid: the
    /// key `keys/_shared/0.5` §10.3 chooses is that one.
    pub tsp_hybrid_key: bool,
    /// Whether it publishes an ML-DSA-65 key under `authentication`, which a
    /// TSP message to a hybrid or `pq` peer is signed with.
    pub tsp_ml_dsa_65: bool,
    /// Verification methods under `keyAgreement`, `authentication` or
    /// `assertionMethod` whose public key does not decode. A corrupted or
    /// tampered post-quantum key would otherwise read as "no key", so the
    /// document would look classical rather than broken.
    pub undecodable_keys: Vec<String>,
}

/// The verdict on a DID's post-quantum readiness for DIDComm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readiness {
    /// Opted in: hybrid envelopes reach it, with this ML-KEM parameter set.
    Ready(KemSet),
    /// Publishes an ML-KEM key but no `pq-hybrid` accept profile: senders
    /// stay classical. Add the profile to its `DIDCommMessaging` service.
    KeyWithoutProfile,
    /// Accepts `pq-hybrid` but publishes no usable ML-KEM key: senders stay
    /// classical. Add an ML-KEM key under `keyAgreement`.
    ProfileWithoutKey,
    /// Opts in with an ML-KEM key but has no classical key to pair it with
    /// (the hybrid envelope needs both): senders stay classical, or fail.
    NoClassicalKey,
    /// Neither: classical DIDComm only.
    Classical,
    /// A method that cannot carry an ML-KEM key (did:peer, did:key): it
    /// needs a new DID (did:webvh) to opt in.
    CannotCarry,
}

impl Readiness {
    /// Whether hybrid envelopes reach it.
    pub fn is_ready(self) -> bool {
        matches!(self, Readiness::Ready(_))
    }

    /// A short label for a table cell.
    pub fn label(self) -> &'static str {
        match self {
            Readiness::Ready(KemSet::MlKem1024) => "ready (ML-KEM-1024)",
            Readiness::Ready(KemSet::MlKem768) => "ready (ML-KEM-768)",
            Readiness::Ready(_) => "ready",
            Readiness::KeyWithoutProfile => "key, no accept profile",
            Readiness::ProfileWithoutKey => "profile, no ML-KEM key",
            Readiness::NoClassicalKey => "ML-KEM, no X25519 to pair",
            Readiness::Classical => "classical",
            Readiness::CannotCarry => "classical (method can't opt in)",
        }
    }

    /// What to do about it, or `None` when nothing is needed.
    pub fn advice(self) -> Option<&'static str> {
        match self {
            Readiness::Ready(KemSet::MlKem1024) => None,
            Readiness::Ready(KemSet::MlKem768) => {
                Some("add an ML-KEM-1024 key for CNSA 2.0 (mediator-setup --add-ml-kem)")
            }
            Readiness::Ready(_) => None,
            Readiness::KeyWithoutProfile => {
                Some("add `didcomm/v2;env=pq-hybrid` to the DIDCommMessaging service's accept list")
            }
            Readiness::ProfileWithoutKey => Some("add an ML-KEM key under keyAgreement"),
            Readiness::NoClassicalKey => Some("add an X25519 key under keyAgreement"),
            Readiness::Classical => {
                Some("add an ML-KEM key and the pq-hybrid accept profile (did:webvh)")
            }
            Readiness::CannotCarry => {
                Some("move to a DID method that can publish ML-KEM keys (did:webvh)")
            }
        }
    }
}

impl DidPqc {
    /// Read `doc`, the resolved document of `did`.
    ///
    /// The keys of a document that lists more than
    /// [`Document::check_key_limits`] allows are not read: the result then
    /// names none.
    /// [`MediatorConsole::pqc_of`](crate::MediatorConsole::pqc_of) reports such
    /// a document as an error.
    pub fn assess(did: &str, doc: &Document) -> Self {
        if doc.check_key_limits().is_err() {
            return Self {
                did: did.to_string(),
                accepts_hybrid: advertises_pq_hybrid(doc),
                posture: Some(crypto_posture(doc).effective),
                ..Self::default()
            };
        }
        let ka = doc.find_key_agreement(None);
        let key_of = |set| select_ml_kem_key(doc, &ka, set).map(|(kid, _)| kid.to_string());
        let ml_kem_codecs = [
            KemSet::MlKem768.public_codec(),
            KemSet::MlKem1024.public_codec(),
        ];
        let mut undecodable_keys: Vec<String> = Vec::new();
        let mut classical_key_agreement = false;
        for kid in &ka {
            let Some(vm) = doc
                .get_verification_method(kid)
                .or_else(|| embedded(&doc.key_agreement, kid))
            else {
                continue;
            };
            match vm.decode_public_key() {
                Ok((codec, _)) if !ml_kem_codecs.contains(&codec) => {
                    classical_key_agreement = true;
                }
                Ok(_) => {}
                Err(_) => undecodable_keys.push(kid.to_string()),
            }
        }

        let mut ml_dsa = Vec::new();
        let signing = doc
            .find_authentication(None)
            .into_iter()
            .chain(doc.find_assertion_method(None));
        for kid in signing {
            if ml_dsa.iter().any(|(k, _)| k == kid) {
                continue;
            }
            let vm = doc
                .get_verification_method(kid)
                .or_else(|| embedded(&doc.authentication, kid))
                .or_else(|| embedded(&doc.assertion_method, kid));
            let Some(vm) = vm else {
                continue;
            };
            let Ok((codec, _)) = vm.decode_public_key() else {
                if !undecodable_keys.iter().any(|k| k == kid) {
                    undecodable_keys.push(kid.to_string());
                }
                continue;
            };
            if let Some(set) = ml_dsa::ParameterSet::ALL
                .into_iter()
                .find(|s| s.public_codec() == codec)
            {
                ml_dsa.push((kid.to_string(), set));
            }
        }

        let report = crypto_posture(doc);
        let tsp_hybrid_key = matches!(
            report.tsp_encryption_key,
            Some(TspEncryptionKey::MlKem768X25519 { .. })
        );
        let tsp_ml_dsa_65 = doc.find_authentication(None).into_iter().any(|kid| {
            ml_dsa
                .iter()
                .any(|(k, set)| k == kid && *set == ml_dsa::ParameterSet::MlDsa65)
        });

        Self {
            posture: Some(report.effective),
            tsp_hybrid_key,
            tsp_ml_dsa_65,
            did: did.to_string(),
            ml_kem_1024: key_of(KemSet::MlKem1024),
            ml_kem_768: key_of(KemSet::MlKem768),
            accepts_hybrid: advertises_pq_hybrid(doc),
            classical_key_agreement,
            ml_dsa,
            undecodable_keys,
        }
    }

    /// The strongest ML-KEM key it publishes, whether or not it opts in.
    pub fn strongest_kem(&self) -> Option<KemSet> {
        if self.ml_kem_1024.is_some() {
            Some(KemSet::MlKem1024)
        } else if self.ml_kem_768.is_some() {
            Some(KemSet::MlKem768)
        } else {
            None
        }
    }

    /// The verdict.
    pub fn readiness(&self) -> Readiness {
        match (self.strongest_kem(), self.accepts_hybrid) {
            (Some(set), true) if self.classical_key_agreement => Readiness::Ready(set),
            // ML-KEM with nothing to pair it with: no hybrid envelope either.
            (Some(_), true) => Readiness::NoClassicalKey,
            (Some(_), false) => Readiness::KeyWithoutProfile,
            (None, true) => Readiness::ProfileWithoutKey,
            (None, false) if cannot_carry(&self.did) => Readiness::CannotCarry,
            (None, false) => Readiness::Classical,
        }
    }

    /// The DID method, `peer` for `did:peer:2…`.
    pub fn method(&self) -> &str {
        method_of(&self.did)
    }
}

/// What a DIDComm message between two parties gets, as the TDK and the
/// mediator choose it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hybrid {
    /// Anoncrypt to the recipient: hybrid when the recipient opts in.
    pub anoncrypt: Option<KemSet>,
    /// Authcrypt from the sender: hybrid only when both opt in.
    pub authcrypt: Option<KemSet>,
}

/// What a message from `sender` to `recipient` gets: the recipient's
/// strongest ML-KEM key, for anoncrypt when it opts in and for authcrypt
/// when both do.
pub fn hybrid_between(sender: &DidPqc, recipient: &DidPqc) -> Hybrid {
    let to = match recipient.readiness() {
        Readiness::Ready(set) => Some(set),
        _ => None,
    };
    Hybrid {
        anoncrypt: to,
        authcrypt: to.filter(|_| sender.readiness().is_ready()),
    }
}

/// What a mediator release can do for post-quantum DIDComm. The release
/// alone can't show whether the build has the `post-quantum` feature (on by
/// default); a mediator built without it refuses hybrid envelopes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediatorRelease {
    /// Opens ML-KEM-768 hybrid envelopes ([`PQ_HYBRID_SINCE`]).
    pub hybrid_768: bool,
    /// Accepts them over REST `/inbound` too ([`PQ_REST_INBOUND_SINCE`]).
    pub rest_inbound: bool,
    /// Opens and prefers ML-KEM-1024 ([`ML_KEM_1024_SINCE`]).
    pub ml_kem_1024: bool,
}

impl MediatorRelease {
    /// From a release (`0.64.0`, a pre-release suffix ignored); `None` when
    /// it doesn't parse.
    pub fn of(version: &str) -> Option<Self> {
        let v = crate::console::parse_version(version)?;
        Some(Self {
            hybrid_768: v >= PQ_HYBRID_SINCE,
            rest_inbound: v >= PQ_REST_INBOUND_SINCE,
            ml_kem_1024: v >= ML_KEM_1024_SINCE,
        })
    }

    /// Whether this release can open envelopes made with `set`.
    pub fn opens(&self, set: KemSet) -> bool {
        match set {
            KemSet::MlKem768 => self.hybrid_768,
            KemSet::MlKem1024 => self.ml_kem_1024,
            // A parameter set newer than this console: no release known to open it.
            _ => false,
        }
    }
}

/// The mediator's post-quantum readiness: what its DID publishes, what its
/// release can do, and whether the two agree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediatorPqc {
    /// Its DID document, assessed.
    pub did: DidPqc,
    /// Its release, when the console could read it.
    pub release: Option<MediatorRelease>,
}

/// Something wrong with a mediator's post-quantum set-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MediatorIssue {
    /// Its DID publishes a key that does not decode, by id: a corrupted or
    /// tampered document. The readiness shown may understate what it intends.
    UndecodableKey(String),
    /// Its DID advertises a parameter set its release cannot open: senders
    /// that opt in will be refused. Upgrade the mediator.
    ReleaseTooOld(KemSet),
    /// It opts in, but its release refuses hybrid envelopes over REST
    /// `/inbound`; WebSocket senders are unaffected.
    RestInboundRefuses,
    /// Its release supports hybrid DIDComm, its DID does not opt in.
    NotAdvertised(Readiness),
}

impl MediatorPqc {
    /// What needs attention, most serious first.
    pub fn issues(&self) -> Vec<MediatorIssue> {
        let readiness = self.did.readiness();
        let mut out: Vec<MediatorIssue> = self
            .did
            .undecodable_keys
            .iter()
            .cloned()
            .map(MediatorIssue::UndecodableKey)
            .collect();
        if let Some(release) = self.release {
            for (published, set) in [
                (self.did.ml_kem_1024.is_some(), KemSet::MlKem1024),
                (self.did.ml_kem_768.is_some(), KemSet::MlKem768),
            ] {
                if published && self.did.accepts_hybrid && !release.opens(set) {
                    out.push(MediatorIssue::ReleaseTooOld(set));
                }
            }
            if readiness.is_ready() && release.hybrid_768 && !release.rest_inbound {
                out.push(MediatorIssue::RestInboundRefuses);
            }
            if !readiness.is_ready() && release.hybrid_768 {
                out.push(MediatorIssue::NotAdvertised(readiness));
            }
        } else if !readiness.is_ready() {
            out.push(MediatorIssue::NotAdvertised(readiness));
        }
        out
    }
}

fn embedded<'a>(
    rels: &'a [VerificationRelationship],
    kid: &str,
) -> Option<&'a affinidi_did_common::verification_method::VerificationMethod> {
    rels.iter().find_map(|r| match r {
        VerificationRelationship::VerificationMethod(vm) if vm.id.as_str() == kid => {
            Some(vm.as_ref())
        }
        _ => None,
    })
}

fn method_of(did: &str) -> &str {
    did.split(':').nth(1).unwrap_or("")
}

/// did:peer and did:key cannot publish an ML-KEM key beside their own keys
/// (`mediator-setup` refuses an ML-KEM suite for did:peer).
fn cannot_carry(did: &str) -> bool {
    matches!(method_of(did), "peer" | "key")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pqc(kem1024: bool, kem768: bool, profile: bool) -> DidPqc {
        DidPqc {
            did: "did:webvh:abc:example.com".into(),
            ml_kem_1024: kem1024.then(|| "#key-7".into()),
            ml_kem_768: kem768.then(|| "#key-6".into()),
            accepts_hybrid: profile,
            classical_key_agreement: true,
            ml_dsa: vec![],
            ..Default::default()
        }
    }

    #[test]
    fn assess_reads_the_tsp_posture() {
        // A classical document, as most are today.
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": "did:web:classical.example",
            "verificationMethod": [{
                "id": "did:web:classical.example#x",
                "type": "Multikey",
                "controller": "did:web:classical.example",
                "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
            }],
            "keyAgreement": ["did:web:classical.example#x"],
            "service": [{
                "id": "did:web:classical.example#tsp",
                "type": "TSPTransport",
                "serviceEndpoint": "https://classical.example/tsp",
            }],
        }))
        .unwrap();
        let d = DidPqc::assess("did:web:classical.example", &doc);
        assert_eq!(d.posture, Some(CryptoPosture::Classical));
        assert!(!d.tsp_hybrid_key);
        assert!(!d.tsp_ml_dsa_65);
    }

    #[test]
    fn no_key_is_read_from_a_document_that_lists_too_many() {
        let did = "did:web:many.example";
        let listing = |entries: usize| -> Document {
            serde_json::from_value(serde_json::json!({
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#x"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
                }],
                "keyAgreement": vec![format!("{did}#x"); entries],
            }))
            .unwrap()
        };
        let most = affinidi_did_common::key_limits::MAX_LISTED_KEYS;
        assert!(DidPqc::assess(did, &listing(most)).classical_key_agreement);
        let d = DidPqc::assess(did, &listing(most + 1));
        assert!(!d.classical_key_agreement, "a key was read");
        assert_eq!(d.posture, Some(CryptoPosture::Classical));
    }

    #[test]
    fn an_undecodable_key_is_reported_not_skipped() {
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": "did:web:broken.example",
            "verificationMethod": [{
                "id": "did:web:broken.example#x",
                "type": "Multikey",
                "controller": "did:web:broken.example",
                "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
            }, {
                "id": "did:web:broken.example#pq",
                "type": "Multikey",
                "controller": "did:web:broken.example",
                "publicKeyMultibase": "z0OIl",
            }],
            "keyAgreement": ["did:web:broken.example#x", "did:web:broken.example#pq"],
            "authentication": ["did:web:broken.example#pq"],
        }))
        .unwrap();
        let d = DidPqc::assess("did:web:broken.example", &doc);
        assert_eq!(
            d.undecodable_keys,
            vec!["did:web:broken.example#pq".to_string()]
        );
        assert!(d.classical_key_agreement);
        let m = MediatorPqc {
            did: d,
            release: None,
        };
        assert_eq!(
            m.issues().first(),
            Some(&MediatorIssue::UndecodableKey(
                "did:web:broken.example#pq".into()
            ))
        );
    }

    #[test]
    fn readiness_needs_both_the_key_and_the_profile() {
        assert_eq!(
            pqc(true, true, true).readiness(),
            Readiness::Ready(KemSet::MlKem1024),
            "1024 is preferred"
        );
        assert_eq!(
            pqc(false, true, true).readiness(),
            Readiness::Ready(KemSet::MlKem768)
        );
        assert_eq!(
            pqc(true, false, false).readiness(),
            Readiness::KeyWithoutProfile
        );
        assert_eq!(
            pqc(false, false, true).readiness(),
            Readiness::ProfileWithoutKey
        );
        assert_eq!(pqc(false, false, false).readiness(), Readiness::Classical);
        let peer = DidPqc {
            did: "did:peer:2.Vz6Mk".into(),
            ..pqc(false, false, false)
        };
        assert_eq!(peer.readiness(), Readiness::CannotCarry);
        let no_x25519 = DidPqc {
            classical_key_agreement: false,
            ..pqc(true, false, true)
        };
        assert_eq!(
            no_x25519.readiness(),
            Readiness::NoClassicalKey,
            "hybrid pairs ML-KEM with ECDH"
        );
    }

    #[test]
    fn authcrypt_needs_both_parties_anoncrypt_only_the_recipient() {
        let ready = pqc(true, false, true);
        let classical = pqc(false, false, false);
        let h = hybrid_between(&classical, &ready);
        assert_eq!(h.anoncrypt, Some(KemSet::MlKem1024));
        assert_eq!(h.authcrypt, None);
        let h = hybrid_between(&pqc(false, true, true), &ready);
        assert_eq!(
            h.authcrypt,
            Some(KemSet::MlKem1024),
            "the recipient's key decides"
        );
        assert_eq!(hybrid_between(&ready, &classical).anoncrypt, None);
    }

    #[test]
    fn release_thresholds() {
        let r = MediatorRelease::of("0.60.9").unwrap();
        assert!(!r.hybrid_768);
        let r = MediatorRelease::of("0.62.1").unwrap();
        assert!(r.hybrid_768 && !r.rest_inbound && !r.ml_kem_1024);
        let r = MediatorRelease::of("0.64.0-rc.1").unwrap();
        assert!(r.hybrid_768 && r.rest_inbound && r.ml_kem_1024);
        assert!(MediatorRelease::of("dev").is_none());
    }

    #[test]
    fn a_mediator_advertising_what_it_cannot_open_is_flagged() {
        let m = MediatorPqc {
            did: pqc(true, true, true),
            release: MediatorRelease::of("0.62.0"),
        };
        assert_eq!(
            m.issues(),
            [
                MediatorIssue::ReleaseTooOld(KemSet::MlKem1024),
                MediatorIssue::RestInboundRefuses
            ]
        );
        let m = MediatorPqc {
            did: pqc(false, false, false),
            release: MediatorRelease::of("0.64.0"),
        };
        assert_eq!(
            m.issues(),
            [MediatorIssue::NotAdvertised(Readiness::Classical)]
        );
        let m = MediatorPqc {
            did: pqc(true, true, true),
            release: MediatorRelease::of("0.64.0"),
        };
        assert!(m.issues().is_empty());
    }

    #[test]
    fn a_document_is_read_for_keys_profile_and_signing_keys() {
        // did:key documents carry one key; an X25519 did:key is classical
        // and its method can't opt in.
        let did = "did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let doc: Document = serde_json::from_value(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
            }],
            "keyAgreement": [format!("{did}#z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc")],
        }))
        .expect("a document");
        let p = DidPqc::assess(did, &doc);
        assert!(p.classical_key_agreement);
        assert_eq!(p.strongest_kem(), None);
        assert!(!p.accepts_hybrid);
        assert_eq!(p.readiness(), Readiness::CannotCarry);
        assert_eq!(p.method(), "key");
    }

    #[test]
    fn an_opted_in_document_is_ready_with_its_strongest_kem() {
        let did = "did:webvh:Qm1:example.com";
        let x25519 = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
        let kem = KemSet::MlKem1024.generate(Some(&[7; 64]));
        let kem_mb =
            affinidi_encoding::encode_multikey(KemSet::MlKem1024.public_codec(), &kem.public_bytes);
        let vm = |id: &str, mb: &str| {
            serde_json::json!({
                "id": format!("{did}#{id}"), "type": "Multikey",
                "controller": did, "publicKeyMultibase": mb,
            })
        };
        let mut doc = serde_json::json!({
            "id": did,
            "verificationMethod": [vm("key-2", x25519), vm("key-7", &kem_mb)],
            "keyAgreement": [format!("{did}#key-2"), format!("{did}#key-7")],
            "service": [{
                "id": format!("{did}#didcomm"), "type": "DIDCommMessaging",
                "serviceEndpoint": {
                    "uri": "https://example.com",
                    "accept": ["didcomm/v2", PQ_HYBRID_PROFILE],
                },
            }],
        });
        let read = |doc: &serde_json::Value| {
            DidPqc::assess(
                did,
                &serde_json::from_value(doc.clone()).expect("a document"),
            )
        };
        let p = read(&doc);
        assert_eq!(
            p.ml_kem_1024.as_deref(),
            Some(format!("{did}#key-7").as_str())
        );
        assert_eq!(p.ml_kem_768, None);
        assert!(p.accepts_hybrid && p.classical_key_agreement);
        assert_eq!(p.readiness(), Readiness::Ready(KemSet::MlKem1024));

        // The same keys without the accept profile: published, not opted in.
        doc["service"][0]["serviceEndpoint"]["accept"] = serde_json::json!(["didcomm/v2"]);
        assert_eq!(read(&doc).readiness(), Readiness::KeyWithoutProfile);
    }
}
