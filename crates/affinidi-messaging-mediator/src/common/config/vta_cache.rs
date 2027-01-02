//! VTA secrets cache — thin adapter over [`MediatorSecrets`].
//!
//! The cache is a well-known entry in the unified secret backend
//! (`mediator_vta_last_known_bundle`), HMAC-signed with a key derived from
//! the admin credential, with a configurable TTL. All persistence logic
//! lives in `mediator-common`; this file just bridges the vta-sdk
//! [`SecretCache`] trait to `MediatorSecrets::{load,store}_vta_cached_bundle`.

use super::is_did_update_key;
use affinidi_messaging_mediator_common::{
    MediatorSecrets, VtaCacheRead, secrets::VTA_LAST_KNOWN_BUNDLE,
};
use tracing::{debug, warn};
use vta_sdk::integration::{KeptSecrets, SecretCache};

/// The mediator's implementation of vta-sdk's [`SecretCache`] trait.
///
/// Constructed in `config/mod.rs` with the same `MediatorSecrets` used
/// elsewhere — VTA cache operations go through the same backend as every
/// other secret, with the same HMAC + TTL guarantees.
pub struct MediatorSecretCache {
    secrets: MediatorSecrets,
    ttl_secs: u64,
}

impl MediatorSecretCache {
    /// Construct the cache adapter. `ttl_secs` is parsed from
    /// `[secrets].cache_ttl` (a duration such as `"30d"`) — `0` means no expiry.
    pub fn new(secrets: MediatorSecrets, ttl_secs: u64) -> Self {
        Self { secrets, ttl_secs }
    }

    /// The cache entry, fresh or expired, judged against the configured
    /// `cache_ttl` (#438). Errors read as absent, as in [`SecretCache::load`].
    pub(crate) async fn read(&self) -> VtaCacheRead {
        match self
            .secrets
            .read_vta_cached_bundle(Some(self.ttl_secs))
            .await
        {
            Ok(read) => read,
            Err(e) => {
                warn!("Could not read VTA cache: {e}");
                VtaCacheRead::Absent
            }
        }
    }
}

impl SecretCache for MediatorSecretCache {
    async fn load(&self) -> Result<Option<KeptSecrets>, Box<dyn std::error::Error + Send + Sync>> {
        // Expiry is judged against the configured `cache_ttl`, so
        // `cache_ttl = "0"` lifts an expiry already written into the entry.
        match self.read().await {
            VtaCacheRead::Fresh(cached) => {
                match serde_json::from_value::<KeptSecrets>(cached.bundle) {
                    Ok(kept) => {
                        debug!(
                            fetched_at = cached.fetched_at,
                            ttl_secs = cached.ttl_secs,
                            "Loaded VTA bundle from cache"
                        );
                        Ok(Some(kept))
                    }
                    Err(e) => {
                        warn!("Could not deserialise cached VTA bundle: {e}");
                        Ok(None)
                    }
                }
            }
            VtaCacheRead::Expired(cached) => {
                warn!(
                    fetched_at = cached.fetched_at,
                    ttl_secs = cached.ttl_secs,
                    configured_ttl_secs = self.ttl_secs,
                    "VTA cache has exceeded its TTL; treating as absent",
                );
                Ok(None)
            }
            VtaCacheRead::Absent => {
                debug!("No cached VTA bundle present");
                Ok(None)
            }
        }
    }

    async fn store(
        &self,
        kept: &KeptSecrets,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let mut kept = kept.clone();
        kept.bundle
            .secrets
            .retain(|entry| !is_did_update_key(entry));
        kept.set_aside.retain(|key| !is_did_update_key(&key.entry));
        let value = serde_json::to_value(&kept)?;
        self.secrets
            .store_vta_cached_bundle(value, self.ttl_secs)
            .await
            .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
        debug!("Cached fresh VTA bundle");
        Ok(())
    }

    async fn clear(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.secrets.store().delete(VTA_LAST_KNOWN_BUNDLE).await?;
        debug!("Removed the cached VTA bundle");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_messaging_mediator_common::AdminCredential;
    use affinidi_messaging_mediator_common::secrets::backends::MemoryStore;
    use std::sync::Arc;
    use vta_sdk::did_secrets::DidSecretsBundle;

    async fn secrets_with_entry(ttl_secs: u64) -> MediatorSecrets {
        let secrets = MediatorSecrets::new(Arc::new(MemoryStore::new("memory")));
        secrets
            .store_admin_credential(&AdminCredential {
                did: "did:key:z6MkSAMPLE".into(),
                private_key_multibase: "z3u2SAMPLE".into(),
                vta_did: Some("did:webvh:vta.example.com".into()),
                vta_url: Some("https://vta.example.com".into()),
                context: "mediator".into(),
            })
            .await
            .unwrap();
        let bundle = serde_json::json!({ "did": "did:example:mediator", "secrets": [] });
        secrets
            .store_vta_cached_bundle(bundle, ttl_secs)
            .await
            .unwrap();
        secrets
    }

    /// A DID update key from an older VTA is not kept in the secret backend.
    #[tokio::test]
    async fn a_did_update_key_is_not_cached() {
        let cache = MediatorSecretCache::new(secrets_with_entry(0).await, 0);
        let entry = |fragment: &str| vta_sdk::did_secrets::SecretEntry {
            key_id: format!("did:webvh:QmScid:mediator.example:med#{fragment}"),
            key_type: vta_sdk::keys::KeyType::Ed25519,
            private_key_multibase: "zNotUnderTest".into(),
        };
        cache
            .store(&KeptSecrets::from(DidSecretsBundle {
                did: "did:webvh:QmScid:mediator.example:med".into(),
                secrets: vec![entry("key-0"), entry("pre-rotation-0")],
            }))
            .await
            .unwrap();
        let loaded = cache.load().await.unwrap().expect("cached");
        assert_eq!(loaded.bundle.secrets.len(), 1);
        assert!(loaded.bundle.secrets[0].key_id.ends_with("#key-0"));
    }

    /// #438: `cache_ttl = "0"` (or a longer TTL) loads an entry whose written
    /// TTL has passed; the TTL it was written with alone does not.
    #[tokio::test]
    async fn the_configured_cache_ttl_applies_to_an_entry_already_written() {
        let secrets = secrets_with_entry(1).await;
        tokio::time::sleep(std::time::Duration::from_millis(2_100)).await;

        let written_ttl = MediatorSecretCache::new(secrets.clone(), 1);
        assert!(written_ttl.load().await.unwrap().is_none());
        assert!(matches!(written_ttl.read().await, VtaCacheRead::Expired(_)));

        let no_expiry = MediatorSecretCache::new(secrets.clone(), 0);
        let loaded = no_expiry
            .load()
            .await
            .unwrap()
            .expect("cache_ttl 0 loads it");
        assert_eq!(loaded.bundle.did, "did:example:mediator");
        let longer = MediatorSecretCache::new(secrets, 3_600);
        assert!(longer.load().await.unwrap().is_some());
    }

    /// A mediator put back to a release before `KeptSecrets` reads what this
    /// one stored: the entry has the fields of a plain bundle and no others.
    #[tokio::test]
    async fn an_older_mediator_reads_what_is_stored() {
        let secrets = secrets_with_entry(0).await;
        let cache = MediatorSecretCache::new(secrets.clone(), 0);
        let bundle = DidSecretsBundle {
            did: "did:example:mediator".into(),
            secrets: vec![vta_sdk::did_secrets::SecretEntry {
                key_id: "did:example:mediator#key-0".into(),
                key_type: vta_sdk::keys::KeyType::Ed25519,
                private_key_multibase: "zNotUnderTest".into(),
            }],
        };
        cache
            .store(&KeptSecrets::from(bundle.clone()))
            .await
            .unwrap();
        let entry = secrets.load_vta_cached_bundle().await.unwrap().unwrap();
        assert_eq!(entry.bundle, serde_json::to_value(&bundle).unwrap());
    }

    #[tokio::test]
    async fn a_cleared_cache_is_empty() {
        let secrets = secrets_with_entry(0).await;
        let cache = MediatorSecretCache::new(secrets.clone(), 0);
        assert!(cache.load().await.unwrap().is_some());
        cache.clear().await.unwrap();
        assert!(cache.load().await.unwrap().is_none());
        cache
            .clear()
            .await
            .expect("nothing left to remove is no error");
        assert!(secrets.load_admin_credential().await.unwrap().is_some());
    }
}
