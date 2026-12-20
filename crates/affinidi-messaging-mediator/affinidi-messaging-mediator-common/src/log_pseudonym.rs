//! Keyed pseudonyms for DIDs in log output.
//!
//! The mediator keys accounts, sessions and queues by the SHA-256 of a DID
//! (`did_hash`). Printing that hash in a log line is no privacy at all: anyone
//! holding a DID computes its SHA-256 and greps for it, and anyone holding the
//! logs can test candidate DIDs against them. So log lines carry a **keyed
//! pseudonym** instead:
//!
//! ```text
//! pseudonym = hex(HMAC-SHA256(log_key, did_hash))[..12]
//! ```
//!
//! - `did_hash` is the storage key ([`did_identity::did_hash`]), so a log
//!   site holding only the hash and one holding the DID print the same value.
//! - `log_key` is a per-deployment 256-bit key. The mediator generates it on
//!   first start and persists it in its store
//!   ([`AuxiliaryStore::log_pseudonym_key`](crate::store::AuxiliaryStore::log_pseudonym_key)),
//!   so pseudonyms are stable across restarts and shared by every instance on
//!   the same store. Without the key a pseudonym cannot be linked to a DID.
//! - 12 hex characters (48 bits) is plenty to tell a deployment's DIDs apart
//!   in logs and short enough not to dominate a line. It is a correlation
//!   handle, never an identifier: storage keys are unchanged.
//!
//! The key is never logged. Before a key is installed (subcommands, the
//! standalone processors, early start-up, unit tests) a random per-process key
//! is used: pseudonyms are then consistent within the process only, and still
//! never the raw hash.
//!
//! An operator who needs the pseudonym of a known DID computes the same HMAC
//! with the stored key (see `docs/logging.md` in the mediator crate), or calls
//! [`LogKey::pseudonym_of_did`](crate::log_pseudonym::LogKey::pseudonym_of_did).
//!
//! [`did_identity::did_hash`]: crate::did_identity::did_hash

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::fmt;
use std::sync::{Arc, LazyLock, RwLock};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Hex characters a pseudonym keeps.
pub const PSEUDONYM_LEN: usize = 12;

/// Bytes in a log key.
pub const KEY_BYTES: usize = 32;

/// A per-deployment log pseudonym key. Its `Debug` never shows the bytes.
#[derive(Clone)]
pub struct LogKey(Arc<Zeroizing<[u8; KEY_BYTES]>>);

impl fmt::Debug for LogKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogKey(<redacted>)")
    }
}

impl LogKey {
    /// A fresh random key.
    pub fn generate() -> Self {
        Self(Arc::new(Zeroizing::new(rand::random::<[u8; KEY_BYTES]>())))
    }

    /// The key from its lowercase or uppercase hex form, as the store keeps it.
    /// `None` unless it is exactly [`KEY_BYTES`] bytes of hex.
    pub fn from_hex(hex_key: &str) -> Option<Self> {
        let bytes = Zeroizing::new(hex::decode(hex_key.trim()).ok()?);
        let key: [u8; KEY_BYTES] = bytes.as_slice().try_into().ok()?;
        Some(Self(Arc::new(Zeroizing::new(key))))
    }

    /// The key as hex, for the store. Never log it.
    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(self.0.as_ref().as_ref()))
    }

    /// The pseudonym of a DID hash (the mediator's storage key for a DID).
    pub fn pseudonym_of_hash(&self, did_hash: &str) -> String {
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(self.0.as_ref().as_ref())
            .expect("HMAC-SHA256 takes a key of any length");
        mac.update(did_hash.as_bytes());
        let mut out = hex::encode(mac.finalize().into_bytes());
        out.truncate(PSEUDONYM_LEN);
        out
    }

    /// The pseudonym of a DID: of its hash, so it matches the lines that only
    /// hold the hash.
    pub fn pseudonym_of_did(&self, did: &str) -> String {
        self.pseudonym_of_hash(&crate::did_identity::did_hash(did))
    }
}

/// The key in use. A random one until [`install`] replaces it.
static KEY: LazyLock<RwLock<LogKey>> = LazyLock::new(|| RwLock::new(LogKey::generate()));

/// Use `key` for every pseudonym this process logs from now on. Called once
/// at start, after the store hands back the deployment's key. A process that
/// runs several mediators (tests) shares one key: the last installed.
pub fn install(key: LogKey) {
    *KEY.write().unwrap_or_else(|e| e.into_inner()) = key;
}

/// How [`install_from_store`] came by the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// The store held it.
    Loaded,
    /// This call created it in the store.
    Created,
    /// The store could not give one back (unreadable, or malformed): a
    /// per-process key is in use, and pseudonyms change on restart.
    ProcessOnly,
}

/// Read the deployment's key from `store`, creating it there on first use,
/// and [`install`] it. Never fails: a store that cannot keep it leaves a
/// per-process key in place. The key itself is never logged; the caller logs
/// the returned source (and the error, for `ProcessOnly`).
pub async fn install_from_store(
    store: &dyn crate::store::MediatorStore,
) -> (KeySource, Option<String>) {
    let candidate = LogKey::generate();
    let candidate_hex = candidate.to_hex();
    match store.log_pseudonym_key(&candidate_hex).await {
        Ok(stored) => match LogKey::from_hex(&stored) {
            Some(key) => {
                let source = if stored == *candidate_hex {
                    KeySource::Created
                } else {
                    KeySource::Loaded
                };
                install(key);
                (source, None)
            }
            None => {
                install(candidate);
                (
                    KeySource::ProcessOnly,
                    Some("the stored key is malformed".into()),
                )
            }
        },
        Err(e) => {
            install(candidate);
            (KeySource::ProcessOnly, Some(e.to_string()))
        }
    }
}

fn current() -> LogKey {
    KEY.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The pseudonym of `did_hash` under the installed key, computed only when
/// the log line is actually written: `info!(did = %of_hash(&did_hash), ...)`.
pub fn of_hash(did_hash: &str) -> OfHash<'_> {
    OfHash(did_hash)
}

/// The pseudonym of `did` (hashed first) under the installed key, computed
/// only when the log line is written.
pub fn of_did(did: &str) -> OfDid<'_> {
    OfDid(did)
}

/// The pseudonym of `did_hash` now, as a `String` (for a value kept past the
/// log call, such as a summary's top-N list).
pub fn hash_pseudonym(did_hash: &str) -> String {
    current().pseudonym_of_hash(did_hash)
}

/// `text` with every occurrence of `did` replaced by its pseudonym, for a log
/// line that embeds an error which may echo the DID. Left as is unless `did`
/// looks like a DID (`did:` and more), so a short or empty string a client
/// sent cannot garble the text.
pub fn redact_did_in(text: &str, did: &str) -> String {
    if did.len() > "did:".len() && did.starts_with("did:") {
        text.replace(did, &current().pseudonym_of_did(did))
    } else {
        text.to_string()
    }
}

/// See [`of_hash`].
#[derive(Clone, Copy)]
pub struct OfHash<'a>(&'a str);

impl fmt::Display for OfHash<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&current().pseudonym_of_hash(self.0))
    }
}

impl fmt::Debug for OfHash<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// See [`of_did`].
#[derive(Clone, Copy)]
pub struct OfDid<'a>(&'a str);

impl fmt::Display for OfDid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&current().pseudonym_of_did(self.0))
    }
}

impl fmt::Debug for OfDid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:example:alice";

    fn key(byte: u8) -> LogKey {
        LogKey::from_hex(&hex::encode([byte; KEY_BYTES])).expect("valid key")
    }

    #[test]
    fn stable_for_the_same_key_and_input() {
        let k = key(1);
        assert_eq!(k.pseudonym_of_did(DID), k.pseudonym_of_did(DID));
        // The same key read back from its hex form gives the same pseudonym:
        // what makes them stable across restarts.
        let again = LogKey::from_hex(&k.to_hex()).expect("round trip");
        assert_eq!(k.pseudonym_of_did(DID), again.pseudonym_of_did(DID));
    }

    /// The documented recipe (operations.md, "DID pseudonyms in logs"):
    /// HMAC-SHA256 over the hex DID hash, first 12 hex characters.
    #[test]
    fn matches_the_documented_recipe() {
        assert_eq!(key(1).pseudonym_of_did(DID), "9a4414f14317");
    }

    #[test]
    fn depends_on_the_key() {
        assert_ne!(key(1).pseudonym_of_did(DID), key(2).pseudonym_of_did(DID));
        assert_ne!(
            key(1).pseudonym_of_did(DID),
            key(1).pseudonym_of_did("did:example:bob")
        );
    }

    #[test]
    fn truncated_lowercase_hex() {
        let p = key(3).pseudonym_of_did(DID);
        assert_eq!(p.len(), PSEUDONYM_LEN);
        assert!(
            p.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn never_the_raw_hash() {
        let hash = crate::did_identity::did_hash(DID);
        let k = key(4);
        let p = k.pseudonym_of_hash(&hash);
        assert!(
            !hash.starts_with(&p),
            "a pseudonym must not be a hash prefix"
        );
        assert_ne!(p, hash);
        // A DID and its hash name the same account, so the same pseudonym.
        assert_eq!(k.pseudonym_of_did(DID), p);
    }

    #[test]
    fn the_installed_key_is_used_and_never_shown() {
        let k = key(5);
        install(k.clone());
        let hash = crate::did_identity::did_hash(DID);
        assert_eq!(of_hash(&hash).to_string(), k.pseudonym_of_hash(&hash));
        assert_eq!(of_did(DID).to_string(), k.pseudonym_of_did(DID));
        assert_eq!(format!("{:?}", of_did(DID)), k.pseudonym_of_did(DID));
        assert_eq!(format!("{k:?}"), "LogKey(<redacted>)");
        assert_eq!(
            redact_did_in(&format!("could not resolve {DID}: 404"), DID),
            format!("could not resolve {}: 404", k.pseudonym_of_did(DID))
        );
        assert_eq!(redact_did_in("did: short", "did:"), "did: short");
    }

    #[test]
    fn malformed_hex_keys_are_refused() {
        assert!(LogKey::from_hex("zz").is_none());
        assert!(LogKey::from_hex(&hex::encode([0u8; 16])).is_none());
        assert!(LogKey::from_hex(&hex::encode([0u8; KEY_BYTES])).is_some());
    }
}
