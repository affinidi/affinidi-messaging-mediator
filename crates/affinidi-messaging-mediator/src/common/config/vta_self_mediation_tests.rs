//! A mediator never dials itself for its VTA, whichever transport of the VTA
//! names it: at boot ([`vta_bootstrap`]) and on a refresh tick
//! ([`VtaRefresher`]).
//!
//! Both DIDs are `did:peer:2`, which resolve offline, and the "mediator" is a
//! listener that only counts who connects to it.
//!
//! [`vta_bootstrap`]: super::vta_bootstrap

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use affinidi_messaging_mediator_common::secrets::backends::MemoryStore;
use affinidi_messaging_mediator_common::{AdminCredential, MediatorSecrets};
use affinidi_secrets_resolver::{ThreadedSecretsResolver, secrets::Secret};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_secrets::{DidSecretsBundle, SecretEntry};
use vta_sdk::error::VtaError;
use vta_sdk::integration::{
    self, KeptSecrets, KeyRelease, SecretCache, SecretSource, TransportPreference,
    VtaIntegrationError, VtaServiceConfig,
};

use super::vta_bootstrap::{bootstrap_vta, settle};
use super::vta_cache::MediatorSecretCache;
use crate::common::vta_routes::VtaRoutes;
use crate::tasks::vta_refresh::VtaRefresher;

/// A `did:peer:2` with `services`, in the abbreviated form the DID carries.
fn peer(services: &[Value]) -> String {
    let signing = Secret::generate_ed25519(None, None);
    let agreement = Secret::generate_x25519(None, None).unwrap();
    let mut did = format!(
        "did:peer:2.V{}.E{}",
        signing.get_public_keymultibase().unwrap(),
        agreement.get_public_keymultibase().unwrap()
    );
    for service in services {
        did.push_str(".S");
        did.push_str(&URL_SAFE_NO_PAD.encode(service.to_string()));
    }
    did
}

/// A mediator that answers nobody and counts the connections it gets.
struct Endpoint {
    did: String,
    connections: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Endpoint {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(AtomicUsize::new(0));
        let counter = connections.clone();
        let task = tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        let did = peer(&[
            json!({ "t": "dm", "s": [
                { "uri": format!("http://127.0.0.1:{port}/"), "a": ["didcomm/v2"] },
                { "uri": format!("ws://127.0.0.1:{port}/ws"), "a": ["didcomm/v2"] },
            ]}),
            json!({ "t": "tsp", "s": format!("http://127.0.0.1:{port}/") }),
            json!({ "t": "Authentication", "id": "#auth", "s": format!("http://127.0.0.1:{port}/authenticate") }),
        ]);
        Self {
            did,
            connections,
            task,
        }
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A VTA whose document names these mediators.
fn vta(tsp: Option<&str>, didcomm: Option<&str>) -> String {
    let mut services = Vec::new();
    if let Some(mediator) = didcomm {
        services.push(json!({ "t": "dm", "s": { "uri": mediator, "a": ["didcomm/v2"] } }));
    }
    if let Some(mediator) = tsp {
        services.push(json!({ "t": "tsp", "s": { "uri": mediator } }));
    }
    peer(&services)
}

/// The mediator's configuration for `vta_did`, without a REST URL.
fn service_config(vta_did: String) -> VtaServiceConfig {
    let (did, private_key_multibase, _) = vta_sdk::did_key::generate_did_key().unwrap();
    let mut config = VtaServiceConfig::new(
        CredentialBundle {
            did,
            private_key_multibase,
            vta_did,
            vta_url: None,
        },
        "mediator",
        KeyRelease::UnsealedForSelfServedDid,
    );
    config.auth.timeout = Some(Duration::from_secs(4));
    config
}

/// A cache holding `did`'s bundle, written with a TTL of `ttl_secs`.
async fn cache_for(did: &str, ttl_secs: u64) -> (MediatorSecrets, MediatorSecretCache) {
    let secrets = MediatorSecrets::new(Arc::new(MemoryStore::new("memory")));
    secrets
        .store_admin_credential(&AdminCredential {
            did: "did:key:z6MkAdmin".into(),
            private_key_multibase: "z3u2Admin".into(),
            vta_did: Some("did:example:vta".into()),
            vta_url: None,
            context: "mediator".into(),
        })
        .await
        .unwrap();
    let cache = MediatorSecretCache::new(secrets.clone(), ttl_secs);
    let key = Secret::generate_ed25519(None, None);
    cache
        .store(&KeptSecrets::from(DidSecretsBundle {
            did: did.into(),
            secrets: vec![SecretEntry {
                key_id: format!("{did}#key-1"),
                key_type: vta_sdk::keys::KeyType::Ed25519,
                private_key_multibase: key.get_private_keymultibase().unwrap(),
            }],
        }))
        .await
        .unwrap();
    (secrets, cache)
}

/// Which of the VTA's transports name this mediator.
const NAMING_US: [(&str, bool, bool); 3] = [
    ("TSP only", true, false),
    ("DIDComm only", false, true),
    ("both", true, true),
];

/// The mediator is not listening yet while it boots, so a call through itself
/// can only fail; the expired entry is all there is.
#[tokio::test]
async fn a_boot_with_an_expired_cache_does_not_dial_ourselves() {
    for (case, tsp, didcomm) in NAMING_US {
        let us = Endpoint::start().await;
        let (_, cache) = cache_for(&us.did, 1).await;
        // Past the TTL, which counts whole seconds.
        tokio::time::sleep(Duration::from_millis(2_100)).await;
        let vta = vta(tsp.then_some(&*us.did), didcomm.then_some(&*us.did));
        let booted = bootstrap_vta(&service_config(vta), &cache, None).await;
        assert_eq!(us.connections(), 0, "{case}: the boot dialled ourselves");
        let booted = booted.unwrap_or_else(|e| panic!("{case}: did not boot: {e}"));
        assert_eq!(booted.source, SecretSource::Cache, "{case}");
        assert_eq!(booted.did, us.did, "{case}");
    }
}

#[tokio::test]
async fn a_boot_with_a_fresh_cache_does_not_dial_ourselves() {
    for (case, tsp, didcomm) in NAMING_US {
        let us = Endpoint::start().await;
        let (_, cache) = cache_for(&us.did, 0).await;
        let vta = vta(tsp.then_some(&*us.did), didcomm.then_some(&*us.did));
        let booted = bootstrap_vta(&service_config(vta), &cache, None).await;
        assert_eq!(us.connections(), 0, "{case}: the boot dialled ourselves");
        assert!(booted.is_ok(), "{case}");
    }
}

/// A tick would open a client socket back into this mediator, which competes
/// with every other session of the credential's DID.
#[tokio::test]
async fn a_refresh_tick_does_not_dial_ourselves() {
    for (case, tsp, didcomm) in NAMING_US {
        let us = Endpoint::start().await;
        let (secrets, cache) = cache_for(&us.did, 0).await;
        let vta = vta(tsp.then_some(&*us.did), didcomm.then_some(&*us.did));
        let resolver = Arc::new(ThreadedSecretsResolver::new(None).await.0);
        let refresher = VtaRefresher::new(service_config(vta), secrets, 0, resolver)
            .with_mediator_did(us.did.clone());
        let config = refresher.tick_config().await;
        let _ = integration::startup_with_reason(&config, &cache).await;
        assert_eq!(us.connections(), 0, "{case}: the tick dialled ourselves");
    }
}

/// One transport through us and the other through another mediator: that one is
/// used, at boot and on a tick, and never ourselves.
#[tokio::test]
async fn another_mediator_is_used_and_ourselves_never() {
    for tsp_through_us in [true, false] {
        let (us, other) = (Endpoint::start().await, Endpoint::start().await);
        let vta = if tsp_through_us {
            vta(Some(&us.did), Some(&other.did))
        } else {
            vta(Some(&other.did), Some(&us.did))
        };
        let (secrets, cache) = cache_for(&us.did, 1).await;
        tokio::time::sleep(Duration::from_millis(2_100)).await;
        let config = service_config(vta);

        let booted = bootstrap_vta(&config, &cache, None).await;
        assert_eq!(us.connections(), 0, "the boot dialled ourselves");
        assert!(other.connections() > 0, "the boot skipped the way there");
        // Nobody answers there, so the expired entry is what is left.
        assert_eq!(booted.expect("boots").source, SecretSource::Cache);

        let before = other.connections();
        let resolver = Arc::new(ThreadedSecretsResolver::new(None).await.0);
        let refresher =
            VtaRefresher::new(config, secrets, 0, resolver).with_mediator_did(us.did.clone());
        let config = refresher.tick_config().await;
        let _ = integration::startup_with_reason(&config, &cache).await;
        assert_eq!(us.connections(), 0, "the tick dialled ourselves");
        assert!(
            other.connections() > before,
            "the tick skipped the way there"
        );
    }
}

/// The VTA may name us by a DID URL: a fragment or a query is still us.
#[tokio::test]
async fn a_did_url_of_ours_is_not_dialled() {
    for suffix in ["#auth", "?src=mediator.example.com", "?versionId=1#auth"] {
        for (case, tsp, didcomm) in NAMING_US {
            let us = Endpoint::start().await;
            let named = format!("{}{suffix}", us.did);
            let (secrets, cache) = cache_for(&us.did, 0).await;
            let config = service_config(vta(tsp.then_some(&*named), didcomm.then_some(&*named)));
            let booted = bootstrap_vta(&config, &cache, None).await;
            assert_eq!(us.connections(), 0, "{case} {suffix}: the boot dialled us");
            assert!(booted.is_ok(), "{case} {suffix}");

            let resolver = Arc::new(ThreadedSecretsResolver::new(None).await.0);
            let refresher =
                VtaRefresher::new(config, secrets, 0, resolver).with_mediator_did(us.did.clone());
            let config = refresher.tick_config().await;
            let _ = integration::startup_with_reason(&config, &cache).await;
            assert_eq!(us.connections(), 0, "{case} {suffix}: the tick dialled us");
        }
    }
}

/// Without a cached entry, our DID comes from `mediator.toml`.
#[tokio::test]
async fn a_boot_without_a_cache_does_not_dial_ourselves() {
    for (case, tsp, didcomm) in NAMING_US {
        let us = Endpoint::start().await;
        let store = MediatorSecrets::new(Arc::new(MemoryStore::new("memory")));
        let cache = MediatorSecretCache::new(store, 0);
        let vta = vta(tsp.then_some(&*us.did), didcomm.then_some(&*us.did));
        let booted = bootstrap_vta(&service_config(vta), &cache, Some(&us.did)).await;
        assert_eq!(us.connections(), 0, "{case}: the boot dialled ourselves");
        assert!(booted.is_err(), "{case}: there are no keys to boot with");
    }
}

/// The SDK resolves the VTA's DID again when it dials, so a VTA whose DID did
/// not resolve for the check is asked over REST only.
#[tokio::test]
async fn no_mediator_is_used_while_the_vta_does_not_resolve() {
    let (secrets, _) = cache_for("did:example:us", 0).await;
    let resolver = Arc::new(ThreadedSecretsResolver::new(None).await.0);
    let config = service_config("did:peer:2.unreadable".into());
    let refresher =
        VtaRefresher::new(config, secrets, 0, resolver).with_mediator_did("did:example:us".into());
    assert_eq!(
        refresher.tick_config().await.context.transport_preference,
        TransportPreference::Allow("rest".parse().unwrap())
    );
}

/// A cache past its TTL stands in for a VTA that did not answer. An answer
/// through another mediator, whatever it says, is not bypassed with it.
#[tokio::test]
async fn an_expired_cache_does_not_bypass_an_answer() {
    const US: &str = "did:example:us";
    const OTHER: &str = "did:example:other";
    let (_, cache) = cache_for(US, 1).await;
    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let routes = |didcomm: &str| {
        let service = |kind: &str, uri: &str| json!({ "id": format!("did:example:vta#{kind}"), "type": kind, "serviceEndpoint": uri });
        let document = json!({ "id": "did:example:vta", "service": [
            service("TSPTransport", US), service("DIDCommMessaging", didcomm),
        ]});
        VtaRoutes::from_document(&serde_json::from_value(document).unwrap(), US)
    };
    let boots = async |didcomm: &str, error: VtaError| {
        let fetched = Err(VtaIntegrationError::Vta(error));
        settle(fetched, routes(didcomm), US, "did:example:vta", &cache)
            .await
            .is_ok()
    };
    let busy = || VtaError::Server {
        status: 503,
        body: "busy".into(),
    };
    assert!(!boots(OTHER, VtaError::Forbidden("no".into())).await);
    assert!(!boots(OTHER, busy()).await);
    assert!(boots(OTHER, VtaError::DidcommTransport("lost".into())).await);
    // Only REST was left, which refuses to release keys whoever asks.
    assert!(boots(US, VtaError::Forbidden("no".into())).await);
    // The context has another DID: a wrong setting is not hidden.
    let other_did = Err(VtaIntegrationError::OtherDid {
        context: "mediator".into(),
        context_did: OTHER.into(),
        expected_did: US.into(),
    });
    let settled = settle(other_did, routes(US), US, "did:example:vta", &cache).await;
    assert!(matches!(settled, Err(VtaIntegrationError::OtherDid { .. })));
}
