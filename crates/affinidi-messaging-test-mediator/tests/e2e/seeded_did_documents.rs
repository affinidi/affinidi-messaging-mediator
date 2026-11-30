//! A client whose DID only the test can resolve — a `did:webvh` on a test
//! domain, with no host to fetch it from — authenticates once its document is
//! seeded into the mediator's resolver, through
//! [`TestMediatorBuilder::did_document`] before spawn or
//! [`TestMediatorHandle::seed_did_document`] after.
//!
//! The client's own (SDK) resolver is seeded separately, as a real client
//! would resolve its own DID; the mediator learns the document only through
//! the fixture's hook, so a green authentication proves the hook reached the
//! resolver every mediator path uses.
//!
//! [`TestMediatorBuilder::did_document`]: affinidi_messaging_test_mediator::TestMediatorBuilder::did_document
//! [`TestMediatorHandle::seed_did_document`]: affinidi_messaging_test_mediator::TestMediatorHandle::seed_did_document

use crate::common::init_tracing;

use affinidi_messaging_sdk::profiles::ATMProfile;
use affinidi_messaging_test_mediator::{DidDocument, TestEnvironment, TestMediator};
use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};
use serde_json::json;

/// A `did:webvh` on a domain that never resolves (`.invalid`), its two keys
/// (`#key-0` Ed25519 for authentication, `#key-1` X25519 for key agreement)
/// and its document. With `mediator_did`, the document routes DIDComm and TSP
/// through that mediator, as a real agent's does.
fn webvh_identity(label: u8, mediator_did: Option<&str>) -> (String, Vec<Secret>, DidDocument) {
    let did =
        format!("did:webvh:QmSeededScid0000000000000000000000000000000{label:03}:agent.invalid");
    let signing = Secret::generate_ed25519(Some(&format!("{did}#key-0")), None);
    let agreement =
        Secret::generate_x25519(Some(&format!("{did}#key-1")), None).expect("an X25519 key");
    let mut document = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [
            {
                "id": format!("{did}#key-0"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signing.get_public_keymultibase().unwrap(),
            },
            {
                "id": format!("{did}#key-1"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": agreement.get_public_keymultibase().unwrap(),
            },
        ],
        "authentication": [format!("{did}#key-0")],
        "assertionMethod": [format!("{did}#key-0")],
        "keyAgreement": [format!("{did}#key-1")],
    });
    if let Some(mediator_did) = mediator_did {
        document["service"] = json!([
            {
                "id": format!("{did}#didcomm"),
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": mediator_did, "accept": ["didcomm/v2"] }],
            },
            {
                "id": format!("{did}#tsp"),
                "type": "TSPTransport",
                "serviceEndpoint": mediator_did,
            },
        ]);
    }
    let document = serde_json::from_value(document).expect("a DID document");
    (did, vec![signing, agreement], document)
}

/// Give the SDK the client's keys and its document, as the client itself
/// would have them.
async fn seed_client(env: &TestEnvironment, did: &str, secrets: &[Secret], doc: &DidDocument) {
    env.tdk.secrets_resolver().insert_vec(secrets).await;
    let mut resolver = env.tdk.did_resolver().clone();
    resolver.add_did_document(did, doc.clone()).await;
}

/// Over DIDComm: one `did:webvh` seeded before spawn, one after (its document
/// names the mediator, so it can only be minted once the mediator exists).
/// Each authenticates and opens its websocket.
#[tokio::test]
async fn seeded_did_webvh_clients_authenticate_over_didcomm() {
    init_tracing();

    let (early, early_secrets, early_doc) = webvh_identity(1, None);
    let mediator = TestMediator::builder()
        .did_document(early.clone(), early_doc.clone())
        .local_did(early.clone())
        .spawn()
        .await
        .expect("spawn test mediator");

    let (late, late_secrets, late_doc) = webvh_identity(2, Some(mediator.did()));
    mediator
        .seed_did_document(late.clone(), late_doc.clone())
        .await;
    mediator
        .register_local_did(&late)
        .await
        .expect("register the late DID");

    let env = TestEnvironment::new(mediator)
        .await
        .expect("wire test environment");

    for (alias, did, secrets, doc) in [
        ("seeded-before-spawn", &early, &early_secrets, &early_doc),
        ("seeded-after-spawn", &late, &late_secrets, &late_doc),
    ] {
        seed_client(&env, did, secrets, doc).await;
        let profile = ATMProfile::new(
            &env.atm,
            Some(alias.to_string()),
            did.clone(),
            Some(env.mediator.did().to_string()),
        )
        .await
        .expect("create profile");
        // `live_stream = true`: authenticate (the mediator resolves the
        // client's DID for its sender key) and upgrade to a websocket.
        let added = env
            .atm
            .profile_add(&profile, true)
            .await
            .unwrap_or_else(|e| panic!("{alias} authenticates and connects: {e}"));
        let (profile_did, _) = added.dids().expect("profile has mediator");
        assert_eq!(profile_did, did.as_str());
    }

    env.shutdown().await.expect("env shutdown");
}

/// Over pure TSP (`POST /tsp/authenticate`): the mediator resolves the
/// client's VID to verify its signed statement. A `did:webvh` agent seeded
/// after spawn authenticates and reads its inbox.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn a_seeded_did_webvh_vid_authenticates_over_tsp() {
    use affinidi_messaging_sdk::messages::fetch::FetchOptions;

    init_tracing();

    let mediator = TestMediator::builder()
        .spawn()
        .await
        .expect("spawn test mediator");
    let (agent, secrets, doc) = webvh_identity(3, Some(mediator.did()));
    mediator.seed_did_document(agent.clone(), doc.clone()).await;
    mediator
        .register_local_did(&agent)
        .await
        .expect("register the agent");

    let env = TestEnvironment::new_with_tsp_auth(mediator)
        .await
        .expect("wire TSP-auth test environment");
    seed_client(&env, &agent, &secrets, &doc).await;

    let profile = ATMProfile::new(
        &env.atm,
        Some("agent".to_string()),
        agent.clone(),
        Some(env.mediator.did().to_string()),
    )
    .await
    .expect("create profile");
    let profile = env
        .atm
        .profile_add(&profile, false)
        .await
        .expect("add the agent's profile");

    // Fetching needs the token `/tsp/authenticate` mints.
    let fetched = env
        .atm
        .fetch_messages(&profile, &FetchOptions::default())
        .await
        .expect("the agent authenticates over TSP and fetches its inbox");
    assert!(fetched.success.is_empty(), "a new inbox is empty");

    env.shutdown().await.expect("env shutdown");
}
