//! DID documents a test seeds into the mediator's DID resolver.
//!
//! The mediator resolves every client DID it authenticates or unpacks from
//! with one [`DIDCacheClient`], whose stock resolvers fetch a `did:webvh` (or
//! `did:web`, `did:webs`, …) from its public host. A test DID on a test domain
//! has no host, so without a seam it can never authenticate. A
//! [`SeededDidDocuments`] is that seam: an in-memory map from DID to document,
//! installed at the front of every method's resolver chain, so a seeded DID
//! resolves locally and any other DID falls through to the stock resolvers
//! unchanged.
//!
//! Seed before spawning with [`TestMediatorBuilder::did_document`] or after
//! with [`TestMediatorHandle::seed_did_document`]; both write to the same map,
//! which the resolver reads on every cache miss.
//!
//! [`TestMediatorBuilder::did_document`]: crate::TestMediatorBuilder::did_document
//! [`TestMediatorHandle::seed_did_document`]: crate::TestMediatorHandle::seed_did_document

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use affinidi_did_common::{DID, Document};
use affinidi_did_resolver_cache_sdk::{
    DIDCacheClient, MethodName, Resolution, Resolver, errors::DIDCacheError,
};

/// The name the seeded resolver registers under in each method's chain.
const RESOLVER_NAME: &str = "TestMediatorSeededDidDocuments";

/// The DID methods the seeded resolver is installed for, besides any other
/// method a document seeded before spawn uses. A document seeded after spawn
/// for a method outside this list (and outside those) is not consulted.
const METHODS: [MethodName; 11] = [
    MethodName::Key,
    MethodName::Peer,
    MethodName::Web,
    MethodName::Jwk,
    MethodName::Ethr,
    MethodName::Pkh,
    MethodName::Webvh,
    MethodName::Cheqd,
    MethodName::Scid,
    MethodName::Ebsi,
    MethodName::Webs,
];

/// DID documents seeded for the mediator's resolver; cheap to clone, and every
/// clone shares one map.
#[derive(Clone, Default)]
pub(crate) struct SeededDidDocuments {
    documents: Arc<RwLock<HashMap<String, Document>>>,
}

impl SeededDidDocuments {
    /// Seed `doc` as the document of `did`, replacing an earlier one.
    pub(crate) fn insert(&self, did: String, doc: Document) {
        self.documents
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(did, doc);
    }

    /// The methods of the DIDs seeded so far.
    fn methods(&self) -> Vec<MethodName> {
        self.documents
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .keys()
            .filter_map(|did| DID::parse(did).ok())
            .map(|did| MethodName::from(&did.method()))
            .collect()
    }

    /// Install this map at the front of the resolver's chain for every method
    /// in [`METHODS`] and every method a seeded DID uses.
    pub(crate) fn install(&self, resolver: &mut DIDCacheClient) -> Result<(), DIDCacheError> {
        let mut methods: Vec<MethodName> = METHODS.to_vec();
        for method in self.methods() {
            if !methods.contains(&method) {
                methods.push(method);
            }
        }
        for method in methods {
            resolver.prepend_resolver(method, Box::new(self.clone()))?;
        }
        Ok(())
    }
}

impl Resolver for SeededDidDocuments {
    fn name(&self) -> &str {
        RESOLVER_NAME
    }

    /// The seeded document for `did` (as given, then as the bare DID without
    /// path, query or fragment), or `None` to pass it to the next resolver.
    fn resolve(&self, did: &DID) -> Resolution {
        let documents = self
            .documents
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let method = did.method_ref();
        documents
            .get(&did.to_string())
            .or_else(|| documents.get(&format!("did:{}:{}", method.name(), method.identifier())))
            .cloned()
            .map(Ok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;

    const DID_WEBVH: &str = "did:webvh:QmSeededScid000000000000000000000000000000001:agent.invalid";

    fn document(did: &str) -> Document {
        serde_json::from_value(serde_json::json!({ "id": did })).expect("a document")
    }

    #[tokio::test]
    async fn a_seeded_did_resolves_and_others_fall_through() {
        let seeded = SeededDidDocuments::default();
        seeded.insert(DID_WEBVH.to_string(), document(DID_WEBVH));

        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        seeded.install(&mut resolver).unwrap();

        let resolved = resolver.resolve(DID_WEBVH).await.unwrap();
        assert_eq!(resolved.doc.id.as_str(), DID_WEBVH);
        let with_fragment = resolver
            .resolve(&format!("{DID_WEBVH}#key-0"))
            .await
            .unwrap();
        assert_eq!(with_fragment.doc.id.as_str(), DID_WEBVH);

        // A did:key still resolves through the stock resolver behind it.
        let did_key = "did:key:z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        assert_eq!(
            resolver.resolve(did_key).await.unwrap().doc.id.as_str(),
            did_key
        );
    }

    #[tokio::test]
    async fn a_document_seeded_after_install_resolves() {
        let seeded = SeededDidDocuments::default();
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        seeded.install(&mut resolver).unwrap();

        seeded.insert(DID_WEBVH.to_string(), document(DID_WEBVH));
        let resolved = resolver.resolve(DID_WEBVH).await.unwrap();
        assert_eq!(resolved.doc.id.as_str(), DID_WEBVH);
    }
}
