//! A forward whose next hop advertises an endpoint the forwarding egress
//! policy refuses (cloud metadata, a private range) is refused when it
//! arrives, with the uniform `delivery.refused`, instead of being queued for
//! the forwarding processor to refuse at send.
//!
//! Loopback is not covered here: this harness's builds admit it so that
//! mediators can forward to each other on 127.0.0.1. The mediator-common unit
//! tests cover it.

use crate::common::init_tracing;

use affinidi_messaging_didcomm::Message;
use affinidi_messaging_test_mediator::{Cidr, TestEnvironment, TestMediator, TestUser, acl};
use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
use serde_json::json;
use uuid::Uuid;

/// A next hop whose DIDComm service is `endpoint`.
fn next_hop_at(endpoint: &str) -> String {
    DID::generate_did_peer(
        vec![
            (PeerKeyRole::Verification, KeyType::Ed25519),
            (PeerKeyRole::Encryption, KeyType::X25519),
        ],
        Some(endpoint.to_string()),
    )
    .expect("generate did:peer")
    .0
}

/// Forward a basic message from `sender` to `next` through the mediator.
async fn send_forward(env: &TestEnvironment, sender: &TestUser, next: &str) -> Result<(), String> {
    let msg = Message::build(
        Uuid::new_v4().to_string(),
        "https://didcomm.org/basicmessage/2.0/message".to_string(),
        json!({ "content": "egress probe" }),
    )
    .to(next.to_string())
    .finalize();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, next, None, None)
        .await
        .expect("anoncrypt to the next hop");
    let (id, forward) = env
        .atm
        .routing()
        .forward_message(
            &sender.profile,
            false,
            &packed,
            env.mediator.did(),
            next,
            None,
            None,
        )
        .await
        .expect("wrap forward");
    env.atm
        .send_message(&sender.profile, &forward, &id, false, false)
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

#[tokio::test]
async fn a_forward_to_an_internal_endpoint_is_refused_on_arrival() {
    init_tracing();

    let mediator = TestMediator::builder()
        .enable_forwarding(true)
        .enable_external_forwarding(true)
        .global_acl_default(acl::allow_all())
        .spawn()
        .await
        .expect("spawn forwarding mediator");
    let env = TestEnvironment::new(mediator)
        .await
        .expect("wire SDK environment");
    let alice = env.add_user("Alice").await.expect("add Alice");

    // Control: a public endpoint is accepted for relay.
    send_forward(&env, &alice, &next_hop_at("https://mediator.example.com"))
        .await
        .expect("a forward to a public endpoint is accepted");

    for endpoint in [
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/inbound",
    ] {
        let error = send_forward(&env, &alice, &next_hop_at(endpoint))
            .await
            .expect_err("a forward to an internal endpoint is refused");
        assert!(
            error.contains("delivery.refused"),
            "{endpoint}: expected delivery.refused, got: {error}"
        );
    }

    env.shutdown().await.expect("shutdown");
}

/// `egress_allowed_cidrs` lets a mediator relay to peers on an internal
/// network: a forward to an address in an allowed range is accepted. Cloud
/// metadata, and private ranges the operator did not list, are still refused.
#[tokio::test]
async fn an_allowed_private_range_is_accepted_for_relay() {
    init_tracing();

    let mediator = TestMediator::builder()
        .enable_forwarding(true)
        .enable_external_forwarding(true)
        .egress_allowed_cidrs(["10.0.0.0/8".parse::<Cidr>().expect("CIDR")])
        .global_acl_default(acl::allow_all())
        .spawn()
        .await
        .expect("spawn forwarding mediator");
    let env = TestEnvironment::new(mediator)
        .await
        .expect("wire SDK environment");
    let alice = env.add_user("Alice").await.expect("add Alice");

    send_forward(&env, &alice, &next_hop_at("https://10.0.0.5/inbound"))
        .await
        .expect("a forward to an allowed private range is accepted");

    for endpoint in [
        "https://169.254.169.254/latest/meta-data/",
        "https://192.168.1.10/inbound",
    ] {
        let error = send_forward(&env, &alice, &next_hop_at(endpoint))
            .await
            .expect_err("a forward outside the allowed range is refused");
        assert!(
            error.contains("delivery.refused"),
            "{endpoint}: expected delivery.refused, got: {error}"
        );
    }

    env.shutdown().await.expect("shutdown");
}
