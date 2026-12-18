//! `--add-ml-kem`: opt an already-provisioned mediator with a locally
//! generated did:webvh in to hybrid post-quantum DIDComm.
//!
//! Appends one log entry that publishes an ML-KEM-1024 and an ML-KEM-768
//! key-agreement key (whichever is missing) and the
//! `didcomm/v2;env=pq-hybrid` accept profile, signed with the pre-rotation
//! key `mediator-setup` stored. The X25519 key stays, so classical senders
//! are unaffected.
//!
//! The mediator binary serving the DID must be built with its `post-quantum`
//! feature (on by default): once the DID publishes ML-KEM keys, PQ-capable
//! senders encrypt to them, and a build without the feature refuses those
//! messages.
//!
//! Writes, in this order: the operating secrets (with the new ML-KEM
//! secrets), the rotated log update keys, `did.jsonl`, then `did-web.json`
//! when setup wrote one. A run that stops
//! part-way is completed by running it again: secrets already stored but
//! not yet published are reused, and the signer is whichever stored key the
//! log's pre-rotation commitment names.

use std::path::{Path, PathBuf};

use affinidi_messaging_mediator_common::{MediatorSecrets, OPERATING_SECRETS};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use didwebvh_rs::{
    DIDWebVHState,
    log_entry::LogEntry,
    update::{UpdateDIDConfig, update_did},
};

use crate::config_writer;
use crate::consts::{KIND_WEBVH_UPDATE_KEYS, WEBVH_UPDATE_KEYS};
use crate::generators::did_webvh::{
    ML_KEM_768_FRAGMENT, ML_KEM_1024_FRAGMENT, WebvhUpdateKeys, log_webvh_did, opt_in_to_pq_hybrid,
    webvh_log_to_did_web, webvh_signing_key,
};

/// Envelope kind of the [`OPERATING_SECRETS`] entry, as the mediator reads it.
const KIND_OPERATING_SECRETS: &str = "operating-secrets";

/// The parameter sets a post-quantum mediator publishes, strongest first,
/// with the fragments the `ml-kem-1024` key suite gives them.
const ML_KEM_KEYS: [(KeyType, &str); 2] = [
    (KeyType::MlKem1024, ML_KEM_1024_FRAGMENT),
    (KeyType::MlKem768, ML_KEM_768_FRAGMENT),
];

/// The result of [`add_ml_kem_entry`]: what to store and publish.
pub struct MlKemUpdate {
    /// The full log with the new entry appended (`did.jsonl` content).
    pub log: String,
    /// The operating secrets, with the ML-KEM secrets the new entry publishes.
    pub operating_secrets: Vec<Secret>,
    /// The log keys after the update: the signer becomes the update key, and
    /// a fresh pre-rotation key is committed to.
    pub update_keys: WebvhUpdateKeys,
    /// Ids of the verification methods the entry added.
    pub added: Vec<String>,
}

/// Append to `log` an entry that publishes the missing ML-KEM keys and the
/// pq-hybrid accept profile. `Ok(None)` when both parameter sets are already
/// published.
pub async fn add_ml_kem_entry(
    log: &str,
    mut operating_secrets: Vec<Secret>,
    update_keys: WebvhUpdateKeys,
) -> anyhow::Result<Option<MlKemUpdate>> {
    let entries = log
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| LogEntry::deserialize_string(line, None))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("did.jsonl is not a did:webvh log: {e}"))?;
    let mut state = DIDWebVHState::from_log_entries(entries);
    state
        .validate()
        .and_then(|report| report.assert_complete())
        .map_err(|e| anyhow::anyhow!("did.jsonl does not verify: {e}"))?;
    let last = state
        .log_entries()
        .last()
        .ok_or_else(|| anyhow::anyhow!("did.jsonl is empty"))?;
    let params = &last.validated_parameters;
    if params.deactivated == Some(true) {
        anyhow::bail!("the mediator DID is deactivated");
    }
    if params.witness.as_ref().is_some_and(|w| !w.is_empty()) {
        anyhow::bail!(
            "the did:webvh log requires witness proofs, which this tool cannot collect; \
             update it with the didwebvh-rs tooling instead"
        );
    }
    let next_key_hashes: Vec<String> = params
        .next_key_hashes
        .as_ref()
        .map(|hashes| hashes.iter().map(|h| h.as_str().to_string()).collect())
        .unwrap_or_default();

    let mut document = last.get_did_document()?;
    let did = document["id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("the DID document has no `id`"))?
        .to_string();
    let published = |doc: &serde_json::Value, field: &str| -> Vec<String> {
        doc[field]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().or_else(|| item["id"].as_str()))
                    .filter_map(fragment)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let key_agreement = published(&document, "keyAgreement");
    let mut taken = published(&document, "verificationMethod");
    taken.extend(
        operating_secrets
            .iter()
            .filter_map(|s| fragment(&s.id).map(str::to_string)),
    );

    // The DID the runtime secrets are keyed under (did:webvh, or did:scid
    // when presented as one); the existing key-agreement secret names it.
    let secret_did = operating_secrets
        .iter()
        .find(|s| s.get_key_type() == KeyType::X25519)
        .and_then(|s| s.id.split_once('#'))
        .map(|(did, _)| did.to_string())
        .ok_or_else(|| anyhow::anyhow!("the operating secrets hold no X25519 key"))?;

    let mut new_keys: Vec<(String, String)> = Vec::new();
    for (key_type, standard) in ML_KEM_KEYS {
        let of_type = |s: &&Secret| s.get_key_type() == key_type;
        if operating_secrets
            .iter()
            .filter(of_type)
            .any(|s| fragment(&s.id).is_some_and(|f| key_agreement.iter().any(|k| k == f)))
        {
            continue;
        }
        // Stored by an earlier run that stopped before publishing: reuse it.
        let pending = operating_secrets
            .iter()
            .filter(of_type)
            .find_map(|s| fragment(&s.id).map(str::to_string));
        let frag = match pending {
            Some(frag) => frag,
            None => {
                let frag = if taken.iter().any(|t| t == standard) {
                    free_fragment(&taken)
                } else {
                    standard.to_string()
                };
                let key = match key_type {
                    KeyType::MlKem1024 => Secret::generate_ml_kem_1024(None, None),
                    _ => Secret::generate_ml_kem_768(None, None),
                };
                let mut key = key;
                key.id = format!("{secret_did}#{frag}");
                operating_secrets.push(key);
                taken.push(frag.clone());
                frag
            }
        };
        let public = operating_secrets
            .iter()
            .find(|s| fragment(&s.id) == Some(frag.as_str()))
            .ok_or_else(|| anyhow::anyhow!("internal error: ML-KEM secret #{frag} missing"))?
            .get_public_keymultibase()
            .map_err(|e| anyhow::anyhow!("Failed to get ML-KEM public key: {e}"))?;
        new_keys.push((frag, public));
    }
    if new_keys.is_empty() {
        return Ok(None);
    }
    let fragments: Vec<(&str, String)> = new_keys
        .iter()
        .map(|(frag, public)| (frag.as_str(), public.clone()))
        .collect();
    opt_in_to_pq_hybrid(&mut document, &did, &fragments)?;

    // Pre-rotation: the entry is signed by the key the previous entry
    // committed to. That is the stored next key, or — when an earlier run
    // stored the rotated keys but not the log — the stored update key.
    let committed = |key: &Secret| {
        key.get_public_keymultibase_hash()
            .is_ok_and(|hash| next_key_hashes.contains(&hash))
    };
    let (signer, next) = if committed(&update_keys.next_key) {
        (
            update_keys.next_key,
            webvh_signing_key("next authorization")?,
        )
    } else if committed(&update_keys.update_key) {
        (update_keys.update_key, update_keys.next_key)
    } else {
        anyhow::bail!(
            "neither stored did:webvh key is the one the log's pre-rotation commitment \
             names; the log was updated by other means"
        );
    };
    let signer_mb = signer
        .get_public_keymultibase()
        .map_err(|e| anyhow::anyhow!("Failed to get the update key: {e}"))?;
    let next_hash = next
        .get_public_keymultibase_hash()
        .map_err(|e| anyhow::anyhow!("Failed to hash the next update key: {e}"))?;

    let config = UpdateDIDConfig::builder()
        .state(state)
        .signing_key(signer.clone())
        .document(document)
        .update_keys(vec![signer_mb.into()])
        .next_key_hashes(vec![next_hash.into()])
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to build the did:webvh update: {e}"))?;
    let result = update_did(config)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to update the did:webvh log: {e}"))?;

    let log = format!(
        "{}\n{}\n",
        log.trim_end(),
        serde_json::to_string(result.log_entry())?
    );
    Ok(Some(MlKemUpdate {
        log,
        operating_secrets,
        update_keys: WebvhUpdateKeys {
            update_key: signer,
            next_key: next,
        },
        added: new_keys
            .into_iter()
            .map(|(frag, _)| format!("{did}#{frag}"))
            .collect(),
    }))
}

/// The fragment of a DID URL (`did:…#key-6` → `key-6`).
fn fragment(id: &str) -> Option<&str> {
    id.split_once('#').map(|(_, frag)| frag)
}

/// The first `key-N` fragment, from `key-6` up, that nothing uses.
fn free_fragment(taken: &[String]) -> String {
    (6u32..)
        .map(|n| format!("key-{n}"))
        .find(|frag| !taken.contains(frag))
        .unwrap_or_else(|| "key-pq".to_string())
}

/// `mediator-setup --add-ml-kem`: update the mediator described by the
/// `mediator.toml` at `config_path`.
pub async fn run_add_ml_kem(config_path: &str) -> anyhow::Result<()> {
    let config_path = Path::new(config_path);
    let content = std::fs::read_to_string(config_path)
        .map_err(|e| anyhow::anyhow!("Failed to read {}: {e}", config_path.display()))?;
    let config: toml::Value = toml::from_str(&content)
        .map_err(|e| anyhow::anyhow!("Failed to parse {}: {e}", config_path.display()))?;
    let backend_url = config
        .get("secrets")
        .and_then(|s| s.get("backend"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("{} has no [secrets].backend", config_path.display()))?;
    let log_path = self_hosted_log_path(&config, config_path)?;

    let store = MediatorSecrets::from_url(backend_url)
        .map_err(|e| anyhow::anyhow!("Could not open the secret backend: {e}"))?;
    let operating_secrets: Vec<Secret> = store
        .load_entry(OPERATING_SECRETS, KIND_OPERATING_SECRETS)
        .await
        .map_err(|e| anyhow::anyhow!("Could not read {OPERATING_SECRETS}: {e}"))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "the backend has no {OPERATING_SECRETS}; a VTA-managed mediator takes its \
                 keys from the VTA"
            )
        })?;
    let update_keys: WebvhUpdateKeys = store
        .load_entry(WEBVH_UPDATE_KEYS, KIND_WEBVH_UPDATE_KEYS)
        .await
        .map_err(|e| anyhow::anyhow!("Could not read {WEBVH_UPDATE_KEYS}: {e}"))?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "the backend has no {WEBVH_UPDATE_KEYS}: this DID was not generated by \
                 mediator-setup, or predates it storing the log keys"
            )
        })?;
    let log = std::fs::read_to_string(&log_path)
        .map_err(|e| anyhow::anyhow!("Failed to read {}: {e}", log_path.display()))?;

    let Some(update) = add_ml_kem_entry(&log, operating_secrets, update_keys).await? else {
        // A run that stopped after the log write still owes did-web.json.
        if let Some(path) = refresh_did_web(config_path, &log)? {
            out!("Updated {} from {}.", path.display(), log_path.display());
        }
        out!("The mediator DID already publishes ML-KEM-1024 and ML-KEM-768 keys; nothing to do.");
        return Ok(());
    };

    store
        .store_entry(
            OPERATING_SECRETS,
            KIND_OPERATING_SECRETS,
            &update.operating_secrets,
        )
        .await
        .map_err(|e| anyhow::anyhow!("Failed to store the operating secrets: {e}"))?;
    store
        .store_entry(
            WEBVH_UPDATE_KEYS,
            KIND_WEBVH_UPDATE_KEYS,
            &update.update_keys,
        )
        .await
        .map_err(|e| anyhow::anyhow!("Failed to store the did:webvh update keys: {e}"))?;
    let tmp = log_path.with_extension("jsonl.tmp");
    std::fs::write(&tmp, &update.log)
        .and_then(|()| std::fs::rename(&tmp, &log_path))
        .map_err(|e| anyhow::anyhow!("Failed to write {}: {e}", log_path.display()))?;

    out!("Published in {}:", log_path.display());
    for id in &update.added {
        out!("  \x1b[32m\u{2714}\x1b[0m {id}");
    }
    if let Some(path) = refresh_did_web(config_path, &update.log)? {
        out!("Updated {} to match.", path.display());
    }
    out!(
        "Restart the mediator so it loads the new secrets and serves the new log. If the \
         log or its did:web form is also published elsewhere, publish did.jsonl and \
         did-web.json there after the restart. \
         Senders pick the keys up when their cached copy of the DID document expires."
    );
    out!(
        "\x1b[33mNote:\x1b[0m the mediator binary serving this DID must be built with the \
         `post-quantum` feature (on by default). A build without it cannot open the \
         hybrid post-quantum envelopes PQ-capable senders now address to it, and refuses \
         their messages."
    );
    Ok(())
}

/// Regenerate the `did-web.json` that setup writes next to `config_path`
/// from the last entry of `log`. Does nothing when there is no such file;
/// `Ok(Some(path))` when it was rewritten.
fn refresh_did_web(config_path: &Path, log: &str) -> anyhow::Result<Option<PathBuf>> {
    let path = config_writer::dir_of(config_path).join("did-web.json");
    if !path.exists() {
        return Ok(None);
    }
    let retry = "re-run --add-ml-kem to retry";
    let webvh_did = log_webvh_did(log)
        .ok_or_else(|| anyhow::anyhow!("did.jsonl names no did:webvh DID; {retry}"))?;
    let entry = log
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("did.jsonl is empty"))?;
    let (_, doc) = webvh_log_to_did_web(entry, &webvh_did)
        .map_err(|e| anyhow::anyhow!("Could not derive the did:web document: {e}; {retry}"))?;
    let body = format!("{}\n", doc.trim_end_matches('\n'));
    if std::fs::read_to_string(&path).is_ok_and(|current| current == body) {
        return Ok(None);
    }
    crate::secure_fs::write_sensitive(&path, body)
        .map_err(|e| anyhow::anyhow!("Failed to write {}: {e}; {retry}", path.display()))?;
    Ok(Some(path))
}

/// The local file `[server].did_web_self_hosted` names, relative paths
/// resolved as the mediator resolves them (from its working directory).
fn self_hosted_log_path(config: &toml::Value, config_path: &Path) -> anyhow::Result<PathBuf> {
    let location = config
        .get("server")
        .and_then(|s| s.get("did_web_self_hosted"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "{} has no [server].did_web_self_hosted: this tool updates a mediator \
                 that serves its own did:webvh log",
                config_path.display()
            )
        })?;
    let path = location.strip_prefix("file://").ok_or_else(|| {
        anyhow::anyhow!("did_web_self_hosted = {location:?} is not a local file:// path")
    })?;
    Ok(PathBuf::from(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::KeySuite;
    use crate::generators::did_webvh::generate_did_webvh;
    use affinidi_did_common::{DocumentExt, key_negotiation::recipient_pq_key};

    async fn generated(suites: &[KeySuite]) -> (String, Vec<Secret>, WebvhUpdateKeys) {
        let result = generate_did_webvh(
            "https://mediator.example.com",
            "https://mediator.example.com/mediator/v1",
            suites,
            false,
        )
        .await
        .unwrap();
        // versionTime has second granularity and must increase.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        (result.did_doc, result.secrets, result.update_keys)
    }

    fn last_document(log: &str) -> affinidi_did_common::Document {
        let entry: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        serde_json::from_value(entry["state"].clone()).unwrap()
    }

    /// A classical mediator DID gains both ML-KEM keys in a log entry that
    /// verifies, keeps its X25519 key, and the stored keys can sign the next
    /// update.
    #[tokio::test]
    async fn classical_log_gains_both_ml_kem_keys() {
        let (log, secrets, keys) = generated(&[]).await;
        let update = add_ml_kem_entry(&log, secrets.clone(), keys)
            .await
            .unwrap()
            .expect("an update");

        assert_eq!(update.log.lines().count(), 2);
        let doc = last_document(&update.log);
        let ka = doc.find_key_agreement(None);
        assert!(
            ka.iter().any(|k| k.ends_with("#key-1")),
            "X25519 kept: {ka:?}"
        );
        assert!(recipient_pq_key(&doc, &ka).is_some());
        for (key_type, standard) in ML_KEM_KEYS {
            let secret = update
                .operating_secrets
                .iter()
                .find(|s| s.get_key_type() == key_type)
                .expect("secret stored");
            assert!(
                ka.contains(&secret.id.as_str()),
                "{} in keyAgreement",
                secret.id
            );
            assert_eq!(
                fragment(&secret.id),
                Some(standard),
                "as the key suite places it"
            );
        }
        assert_eq!(update.operating_secrets.len(), secrets.len() + 2);

        // Running again finds nothing to add.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let again = add_ml_kem_entry(&update.log, update.operating_secrets, update.update_keys)
            .await
            .unwrap();
        assert!(again.is_none());
    }

    /// A DID on the ML-KEM-768 suite gains only the ML-KEM-1024 key.
    #[tokio::test]
    async fn ml_kem_768_log_gains_ml_kem_1024_only() {
        let (log, secrets, keys) = generated(&[KeySuite::MlKem768]).await;
        let update = add_ml_kem_entry(&log, secrets.clone(), keys)
            .await
            .unwrap()
            .expect("an update");
        assert_eq!(update.added.len(), 1);
        assert!(update.added[0].ends_with("#key-7"), "{:?}", update.added);
        assert_eq!(update.operating_secrets.len(), secrets.len() + 1);
    }

    /// `did-web.json` written at setup is regenerated from the new entry, so
    /// it lists the ML-KEM keys; without one, none is created.
    #[tokio::test]
    async fn did_web_json_follows_the_new_entry() {
        let (log, secrets, keys) = generated(&[]).await;
        let update = add_ml_kem_entry(&log, secrets, keys)
            .await
            .unwrap()
            .expect("an update");
        let dir = tempfile::TempDir::new().unwrap();
        let config = dir.path().join("mediator.toml");
        let did_web = dir.path().join("did-web.json");

        assert!(refresh_did_web(&config, &update.log).unwrap().is_none());
        assert!(!did_web.exists());

        let webvh_did = log_webvh_did(&log).unwrap();
        let (_, stale) = webvh_log_to_did_web(log.trim_end(), &webvh_did).unwrap();
        std::fs::write(&did_web, stale).unwrap();
        assert_eq!(
            refresh_did_web(&config, &update.log).unwrap(),
            Some(did_web.clone())
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&did_web).unwrap()).unwrap();
        let ka = doc["keyAgreement"].to_string();
        for (_, standard) in ML_KEM_KEYS {
            assert!(ka.contains(&format!("#{standard}")), "{standard} in {ka}");
        }
        assert!(doc["id"].as_str().unwrap().starts_with("did:web:"));
        // Already current: left alone.
        assert!(refresh_did_web(&config, &update.log).unwrap().is_none());
    }

    /// A run that stored the secrets and rotated keys but not the log is
    /// completed by the next run, with the same ML-KEM keys.
    #[tokio::test]
    async fn an_interrupted_run_is_completed() {
        let (log, secrets, keys) = generated(&[]).await;
        let first = add_ml_kem_entry(&log, secrets, keys)
            .await
            .unwrap()
            .expect("an update");
        // The log write was lost: retry against the original log.
        let retry = add_ml_kem_entry(&log, first.operating_secrets.clone(), first.update_keys)
            .await
            .unwrap()
            .expect("an update");
        assert_eq!(retry.added, first.added);
        assert_eq!(retry.operating_secrets.len(), first.operating_secrets.len());
        assert_eq!(retry.log.lines().count(), 2);
    }
}
