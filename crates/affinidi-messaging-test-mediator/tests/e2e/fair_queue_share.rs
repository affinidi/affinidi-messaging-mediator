//! A recipient's queue is shared fairly between its senders
//! (`limits.queued_send_messages_per_peer_busy`,
//! `limits.queued_receive_busy_percent`).
//!
//! Once an inbox is half full, each sender may have fewer messages queued
//! there, so the senders that filled the first half leave room for the rest.
//! These tests drive real sends and assert on the counts of the store as well
//! as on the answers. The recipients do not collect unless a test says so,
//! which to the mediator is the same as collecting and not deleting.

#[cfg(feature = "redis-backend")]
use crate::common;
use crate::common::{basic_message, init_tracing};

use affinidi_messaging_sdk::messages::{FetchDeletePolicy, fetch::FetchOptions};
use affinidi_messaging_test_mediator::{
    TestEnvironment, TestMediator, TestMediatorBuilder, TestUser,
};
use uuid::Uuid;

/// The limits these tests run against: an inbox of 20, busy from 10, where a
/// sender may queue 5 messages, or 2 once it is busy.
const INBOX: i32 = 20;
const PER_PEER: i32 = 5;
const BUSY: i32 = 2;

fn builder(busy: i32) -> TestMediatorBuilder {
    TestMediator::builder()
        .local_direct_delivery(true, false)
        .queue_receive_limit(INBOX)
        .queue_send_limit_per_peer(PER_PEER)
        .queue_send_limit_per_peer_busy(busy)
}

async fn env(builder: TestMediatorBuilder) -> TestEnvironment {
    let mediator = builder.spawn().await.expect("spawn mediator");
    TestEnvironment::new(mediator).await.expect("wire the SDK")
}

async fn pack(env: &TestEnvironment, from: &TestUser, to: &TestUser) -> String {
    let msg = basic_message(&from.did, &to.did, &Uuid::new_v4().to_string());
    env.atm
        .pack_encrypted(&msg, &to.did, Some(&from.did), Some(&from.did))
        .await
        .expect("pack")
        .0
}

async fn submit(env: &TestEnvironment, from: &TestUser, packed: &str) -> Result<(), String> {
    env.atm
        .send_message(
            &from.profile,
            packed,
            &Uuid::new_v4().to_string(),
            false,
            false,
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Direct delivery: the message itself, for a local recipient.
async fn send(env: &TestEnvironment, from: &TestUser, to: &TestUser) -> Result<(), String> {
    let packed = pack(env, from, to).await;
    submit(env, from, &packed).await
}

/// The same message inside a forward addressed to the mediator.
async fn send_forward(env: &TestEnvironment, from: &TestUser, to: &TestUser) -> Result<(), String> {
    let packed = pack(env, from, to).await;
    let (_, forward) = env
        .atm
        .routing()
        .forward_message(
            &from.profile,
            false,
            &packed,
            env.mediator.did(),
            &to.did,
            None,
            None,
        )
        .await
        .expect("wrap forward");
    submit(env, from, &forward).await
}

async fn queued(env: &TestEnvironment, to: &TestUser) -> u32 {
    env.mediator
        .store()
        .account_get(&to.did_hash())
        .await
        .expect("account_get")
        .expect("an account")
        .receive_queue_count
}

async fn queued_from(env: &TestEnvironment, from: &TestUser, to: &TestUser) -> u32 {
    env.mediator
        .store()
        .peer_queue_count(&from.did_hash(), &to.did_hash())
        .await
        .expect("peer_queue_count")
}

/// Send until refused, at most `most` messages; how many were accepted and the
/// refusal.
async fn send_up_to(
    env: &TestEnvironment,
    from: &TestUser,
    to: &TestUser,
    most: i32,
) -> (i32, Option<String>) {
    for sent in 0..most {
        if let Err(e) = send(env, from, to).await {
            return (sent, Some(e));
        }
    }
    (most, None)
}

/// The refusal of the lower limit: retryable, and told apart from
/// `limits.queue.peer`, which says that the recipient is not collecting.
fn assert_busy(refusal: &str) {
    assert!(refusal.contains("limits.queue.recipient"), "{refusal}");
    assert!(refusal.contains("already has its share"), "{refusal}");
    assert!(refusal.contains("503"), "{refusal}");
}

fn assert_peer_full(refusal: &str) {
    assert!(refusal.contains("limits.queue.peer"), "{refusal}");
}

/// Four senders that send all they may leave room for a fifth.
async fn every_sender_is_served(env: TestEnvironment) {
    let bob = env.add_user("bob").await.unwrap();
    let mut accepted = Vec::new();
    for i in 0..4 {
        let sender = env.add_user(&format!("sender-{i}")).await.unwrap();
        let (sent, refusal) = send_up_to(&env, &sender, &bob, PER_PEER + 1).await;
        let refusal = refusal.expect("every sender meets a limit");
        if sent == PER_PEER {
            assert_peer_full(&refusal);
        } else {
            assert_busy(&refusal);
        }
        accepted.push(sent);
    }
    assert_eq!(accepted, [PER_PEER, PER_PEER, BUSY, BUSY]);

    let alice = env.add_user("alice").await.unwrap();
    send(&env, &alice, &bob).await.expect("room for alice");
    send(&env, &alice, &bob).await.expect("up to her share");
    assert_eq!(queued(&env, &bob).await, 16);
    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn every_sender_is_served_in_memory() {
    init_tracing();
    every_sender_is_served(env(builder(BUSY)).await).await;
}

#[cfg(feature = "fjall-backend")]
#[tokio::test]
async fn every_sender_is_served_on_fjall() {
    init_tracing();
    let builder = builder(BUSY).fjall_backend().expect("fjall store");
    every_sender_is_served(env(builder).await).await;
}

/// Off keeps the previous behaviour: the ordinary limits only.
#[tokio::test]
async fn without_the_lower_limit_the_ordinary_limits_apply() {
    init_tracing();
    let env = env(builder(0)).await;
    let bob = env.add_user("bob").await.unwrap();
    for i in 0..4 {
        let sender = env.add_user(&format!("sender-{i}")).await.unwrap();
        assert_eq!(
            send_up_to(&env, &sender, &bob, PER_PEER).await,
            (PER_PEER, None)
        );
    }
    let alice = env.add_user("alice").await.unwrap();
    let refusal = send(&env, &alice, &bob)
        .await
        .expect_err("the inbox is full");
    assert!(refusal.contains("limits.queue.recipient"), "{refusal}");
    env.shutdown().await.unwrap();
}

/// A sender already over the lower limit when the inbox becomes busy keeps
/// what it queued, and may send again once the inbox is no longer busy.
#[tokio::test]
async fn a_sender_over_its_share_keeps_its_messages_and_recovers() {
    init_tracing();
    let env = env(builder(BUSY)).await;
    let bob = env.add_user("bob").await.unwrap();
    let early = env.add_user("early").await.unwrap();
    assert_eq!(send_up_to(&env, &early, &bob, 4).await, (4, None));
    for name in ["second", "third"] {
        let sender = env.add_user(name).await.unwrap();
        assert_eq!(send_up_to(&env, &sender, &bob, 3).await, (3, None));
    }

    assert_eq!(queued(&env, &bob).await, 10, "busy from here");
    assert_busy(&send(&env, &early, &bob).await.expect_err("over its share"));
    assert_eq!(queued_from(&env, &early, &bob).await, 4, "nothing removed");
    assert_eq!(queued(&env, &bob).await, 10);

    env.atm
        .fetch_messages(
            &bob.profile,
            &FetchOptions {
                delete_policy: FetchDeletePolicy::OnReceive,
                ..Default::default()
            },
        )
        .await
        .expect("bob collects");
    send(&env, &early, &bob).await.expect("room again");
    env.shutdown().await.unwrap();
}

/// An account with its own receive limit gets the same share of its queue:
/// twice the inbox is busy at twice the count, with twice the lower limit.
#[tokio::test]
async fn an_account_with_a_larger_inbox_gets_the_limit_in_proportion() {
    init_tracing();
    let env = env(builder(BUSY)).await;
    let bob = env.add_user("bob").await.unwrap();
    env.mediator
        .store()
        .account_change_queue_limits(&bob.did_hash(), None, Some(2 * INBOX))
        .await
        .expect("raise bob's limit");
    for i in 0..4 {
        let sender = env.add_user(&format!("sender-{i}")).await.unwrap();
        assert_eq!(
            send_up_to(&env, &sender, &bob, PER_PEER).await,
            (PER_PEER, None),
            "not busy below 20"
        );
    }
    let alice = env.add_user("alice").await.unwrap();
    let (sent, refusal) = send_up_to(&env, &alice, &bob, PER_PEER).await;
    assert_eq!(sent, 2 * BUSY);
    assert_busy(&refusal.expect("at her share"));
    env.shutdown().await.unwrap();
}

/// One peer on its own reaches the ordinary limit: its inbox is not busy.
#[tokio::test]
async fn a_service_with_a_single_peer_is_unaffected() {
    init_tracing();
    let env = env(builder(BUSY)).await;
    let service = env.add_user("service").await.unwrap();
    let peer = env.add_user("peer").await.unwrap();
    let (sent, refusal) = send_up_to(&env, &peer, &service, PER_PEER + 1).await;
    assert_eq!(sent, PER_PEER);
    assert_peer_full(&refusal.expect("the ordinary limit"));
    env.shutdown().await.unwrap();
}

/// Forwards count towards the same share as direct deliveries.
#[tokio::test]
async fn forwards_and_direct_deliveries_share_one_limit() {
    init_tracing();
    let env = env(builder(BUSY).enable_forwarding(true)).await;
    let bob = env.add_user("bob").await.unwrap();
    for i in 0..2 {
        let sender = env.add_user(&format!("sender-{i}")).await.unwrap();
        assert_eq!(
            send_up_to(&env, &sender, &bob, PER_PEER).await,
            (PER_PEER, None)
        );
    }
    let alice = env.add_user("alice").await.unwrap();
    send_forward(&env, &alice, &bob).await.expect("forward");
    send(&env, &alice, &bob).await.expect("direct");
    assert_busy(
        &send_forward(&env, &alice, &bob)
            .await
            .expect_err("a third, forwarded"),
    );
    assert_busy(&send(&env, &alice, &bob).await.expect_err("a third, direct"));
    env.shutdown().await.unwrap();
}

/// Two instances on one store count together: a sender's messages through
/// either instance use one share, and the inbox is busy for both at once.
#[cfg(feature = "redis-backend")]
#[tokio::test]
async fn two_instances_on_one_store_count_together() {
    /// Its own logical DB: tests in this binary run in parallel.
    const DB: u8 = 8;
    init_tracing();
    let Some(store_a) = common::redis_store(DB, true).await else {
        return;
    };
    let store_b = common::redis_store(DB, false).await.unwrap();
    let a = builder(BUSY).store(store_a).spawn().await.expect("A");
    let b = builder(BUSY)
        .store(store_b)
        .replica_of(a.replica_identity())
        .spawn()
        .await
        .expect("instance B");
    let inbound_b = format!("{}/inbound", b.endpoint().as_str().trim_end_matches('/'));
    let env = TestEnvironment::new(a).await.expect("env");
    let mediator_did = env.mediator.did().to_string();

    // Both instances have one DID, so the SDK always speaks to A. A request
    // for B is posted to it, with the token A issued.
    let send_b = async |from: &TestUser, to: &TestUser| -> Result<(), String> {
        let tokens = env
            .tdk
            .authentication()
            .authenticate(from.did.clone(), mediator_did.clone(), 3, None)
            .await
            .expect("authenticate");
        let response = reqwest::Client::new()
            .post(&inbound_b)
            .bearer_auth(&tokens.access_token)
            .header("content-type", "application/didcomm-encrypted+json")
            .body(pack(&env, from, to).await)
            .send()
            .await
            .expect("POST to B");
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        if status.is_success() {
            Ok(())
        } else {
            Err(format!("{status} {body}"))
        }
    };

    let bob = env.add_user("bob").await.unwrap();
    for i in 0..2 {
        let sender = env.add_user(&format!("sender-{i}")).await.unwrap();
        assert_eq!(send_up_to(&env, &sender, &bob, 3).await, (3, None));
        send_b(&sender, &bob).await.expect("fourth, through B");
        send_b(&sender, &bob).await.expect("fifth, through B");
    }
    assert_eq!(queued(&env, &bob).await, 10, "both instances' messages");

    let alice = env.add_user("alice").await.unwrap();
    send(&env, &alice, &bob).await.expect("first, through A");
    send_b(&alice, &bob).await.expect("second, through B");
    assert_busy(
        &send(&env, &alice, &bob)
            .await
            .expect_err("third, through A"),
    );
    assert_busy(&send_b(&alice, &bob).await.expect_err("third, through B"));
    assert_eq!(queued_from(&env, &alice, &bob).await, 2);

    b.shutdown();
    b.join().await.expect("B joins");
    env.shutdown().await.unwrap();
}

/// Forwards from another mediator keep the ordinary limit while the inbox is
/// busy: there one count may stand for all the users of that mediator.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn a_relayed_message_is_not_held_to_one_senders_share() {
    use affinidi_messaging_test_mediator::topology::TestTopology;
    use std::time::Duration;

    init_tracing();
    let topology = TestTopology::builder()
        .mediators(2)
        .configure_each(|b| {
            b.local_direct_delivery(true, false)
                .global_acl_default(affinidi_messaging_test_mediator::acl::allow_all())
                .queue_receive_limit(INBOX)
                .queue_send_limit_per_peer(PER_PEER)
                .queue_send_limit_per_peer_busy(BUSY)
        })
        .spawn()
        .await
        .expect("two mediators");
    let far = topology.node(1).unwrap();
    let bob = topology.add_user(1, "bob").await.unwrap();
    // The recipient last, so the far mediator learns only who relayed to it.
    let route = [
        topology.mediator_did(0).unwrap().to_string(),
        topology.mediator_did(1).unwrap().to_string(),
        bob.did.clone(),
    ];
    for i in 0..2 {
        let sender = far.add_user(&format!("sender-{i}")).await.unwrap();
        assert_eq!(
            send_up_to(far, &sender, &bob, PER_PEER).await,
            (PER_PEER, None)
        );
    }
    assert_eq!(queued(far, &bob).await, 10, "busy from here");

    // One message from each of as many users as the relay may queue for.
    for i in 0..PER_PEER {
        let user = topology.add_user(0, &format!("user-{i}")).await.unwrap();
        topology
            .node(0)
            .unwrap()
            .atm
            .tsp()
            .send_routed(&user.profile, &route, b"hello")
            .await
            .expect("send through the relay");
    }
    let wanted = 10 + PER_PEER as u32;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while queued(far, &bob).await < wanted && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(queued(far, &bob).await, wanted, "every user is served");

    // A sender of this mediator's own is held to its share meanwhile.
    let local = far.add_user("local").await.unwrap();
    assert_eq!(send_up_to(far, &local, &bob, PER_PEER).await.0, BUSY);
    topology.shutdown().await.expect("shutdown");
}
