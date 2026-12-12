//! A client whose socket is already live asks for its stored inbox again.
//!
//! When the mediator cannot queue a live push, the message stays in the inbox
//! and the socket is sent an unthreaded resync `status`. A `live_delivery:
//! true` on a socket already live changes nothing and pushes nothing (the
//! SDK's receive-leg probe repeats it), so the client asks explicitly:
//! `{"live_delivery": true, "redeliver": true}`. This holds, against a real
//! mediator and the SDK's websocket transport:
//!
//! - a message stored without a live push is not redelivered by a plain
//!   `true` on the live socket;
//! - it is redelivered by `redeliver`, on the same socket, without live
//!   delivery ever being turned off;
//! - a second request within the 5 s floor pushes nothing; one after it
//!   pushes the still-undeleted message again, with the same id.
//!
//! The message is stored straight into the store: that is a push the mediator
//! could not make, as far as the client can tell (a full send queue cannot be
//! staged deterministically).

use crate::common;
use crate::common::now;

use std::time::{Duration, Instant};

use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator_common::did_identity::did_hash;
use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use common::init_tracing;
use serde_json::{Value, json};
use uuid::Uuid;

const PICKUP_STATUS: &str = "https://didcomm.org/messagepickup/3.0/status";
const TEST_TYPE: &str = "https://example.org/live-redelivery/1.0";

/// The floor between two redeliveries on one socket, its activation's
/// included (`MIN_RESYNC_INTERVAL`), with a margin.
const PAST_THE_FLOOR: Duration = Duration::from_millis(5_500);

/// Send `body` as a `live-delivery-change` from `user` over its socket.
async fn live_delivery_change(env: &TestEnvironment, user: &TestUser, body: Value) {
    let mut msg = Message::build(
        Uuid::new_v4().to_string(),
        "https://didcomm.org/messagepickup/3.0/live-delivery-change".to_string(),
        body,
    )
    .from(user.did.clone())
    .to(env.mediator.did().to_string())
    .created_time(now())
    .expires_time(now() + 60)
    .finalize();
    msg.extra.insert("return_route".into(), json!("all"));
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, env.mediator.did(), Some(&user.did), None)
        .await
        .expect("authcrypt to the mediator");
    env.atm
        .send_message(&user.profile, &packed, &msg.id, false, false)
        .await
        .expect("send live-delivery-change");
}

/// The next message on `user`'s live stream within `within` that is not a
/// pickup `status` (the answers to our own live-delivery changes). Left in
/// the inbox (`auto_delete` off), so a later redelivery can push it again.
async fn next_message(env: &TestEnvironment, user: &TestUser, within: Duration) -> Option<Message> {
    let deadline = Instant::now() + within;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        let (msg, _) = env
            .atm
            .message_pickup()
            .live_stream_next(&user.profile, Some(left), false)
            .await
            .expect("live stream")?;
        if msg.typ != PICKUP_STATUS {
            return Some(msg);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_socket_asks_for_its_inbox_again_without_toggling() {
    init_tracing();
    let env = TestEnvironment::spawn().await.expect("env");
    let alice = env.add_user("redeliver-alice").await.expect("add alice");
    let bob = env.add_user("redeliver-bob").await.expect("add bob");
    env.atm
        .profile_enable_websocket(&alice.profile)
        .await
        .expect("alice is live");
    let live_since = Instant::now();
    // Nothing waits yet: the connect's own redelivery finds an empty inbox.
    let got = next_message(&env, &alice, Duration::from_millis(500)).await;
    assert!(got.is_none(), "nothing waits yet: {got:?}");

    // A message for alice that was stored but never pushed live.
    let msg = Message::build(Uuid::new_v4().to_string(), TEST_TYPE.to_string(), json!({}))
        .from(bob.did.clone())
        .to(alice.did.clone())
        .created_time(now())
        .expires_time(now() + 3_600)
        .finalize();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, &alice.did, Some(&bob.did), None)
        .await
        .expect("authcrypt bob -> alice");
    env.mediator
        .store()
        .store_message(
            "test",
            &packed,
            &did_hash(&alice.did),
            Some(&did_hash(&bob.did)),
            now() + 3_600,
            0,
        )
        .await
        .expect("store without a live push");

    // Unchanged: `true` on a socket already live pushes nothing.
    live_delivery_change(&env, &alice, json!({ "live_delivery": true })).await;
    let got = next_message(&env, &alice, Duration::from_secs(1)).await;
    assert!(
        got.is_none(),
        "a repeated live_delivery: true does not redeliver: {got:?}"
    );

    // Past the floor set by the socket's activation, `redeliver` brings it.
    if let Some(wait) = PAST_THE_FLOOR.checked_sub(live_since.elapsed()) {
        tokio::time::sleep(wait).await;
    }
    live_delivery_change(
        &env,
        &alice,
        json!({ "live_delivery": true, "redeliver": true }),
    )
    .await;
    let got = next_message(&env, &alice, Duration::from_secs(3))
        .await
        .expect("the stored message is redelivered on request");
    assert_eq!(got.id, msg.id);
    let asked_at = Instant::now();

    // Within the floor: refused, nothing pushed (the message is still there).
    live_delivery_change(
        &env,
        &alice,
        json!({ "live_delivery": true, "redeliver": true }),
    )
    .await;
    let got = next_message(&env, &alice, Duration::from_secs(1)).await;
    assert!(
        got.is_none(),
        "a second request within 5 s is rate-limited: {got:?}"
    );

    // After it: the still-undeleted message comes again, same id; live
    // delivery was never turned off.
    if let Some(wait) = PAST_THE_FLOOR.checked_sub(asked_at.elapsed()) {
        tokio::time::sleep(wait).await;
    }
    live_delivery_change(
        &env,
        &alice,
        json!({ "live_delivery": true, "redeliver": true }),
    )
    .await;
    let again = next_message(&env, &alice, Duration::from_secs(3))
        .await
        .expect("past the floor, the request is honoured again");
    assert_eq!(again.id, msg.id, "a redelivered message keeps its id");

    env.shutdown().await.expect("shutdown");
}
