//! End-to-end: how messages were protected on arrival, as the mediator
//! reports it — on `messaging/monitor/event` 0.4 batches (served to a
//! `messaging/monitor/subscribe` 0.3 subscription) and in the lifetime
//! counts of `messaging/stats/show` 0.2.

use crate::common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_messaging_didcomm::Message;
use affinidi_messaging_mediator_common::types::accounts::AccountType;
use affinidi_messaging_sdk::protocols::trust_tasks::{
    MonitorSubscription, decode_monitor_event_v0_4,
};
use affinidi_messaging_sdk::tasks::messaging::monitor::subscribe::v0_3::EnvelopeProtection;
use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use serde_json::{Value, json};
use uuid::Uuid;

async fn promoted(env: &TestEnvironment, alias: &str) -> TestUser {
    let user = env.add_user(alias).await.expect("add user");
    env.mediator
        .store()
        .account_set_role(&user.did_hash(), &AccountType::Admin)
        .await
        .expect("promote");
    env.atm
        .profile_add(&user.profile, true)
        .await
        .expect("enable websocket");
    user
}

/// Send an authcrypted message from `sender` to `recipient`, sealed to the
/// recipient (direct delivery). The test users publish X25519 keys only, so
/// it is classical.
async fn send_direct(env: &TestEnvironment, sender: &TestUser, recipient: &TestUser) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let msg = Message::build(
        Uuid::new_v4().to_string(),
        "https://didcomm.org/basicmessage/2.0/message".to_string(),
        json!({ "content": "envelope classification probe" }),
    )
    .to(recipient.did.clone())
    .from(sender.did.clone())
    .created_time(now)
    .expires_time(now + 600)
    .finalize();
    let msg_id = msg.id.clone();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, &recipient.did, Some(&sender.did), Some(&sender.did))
        .await
        .expect("pack");
    env.atm
        .send_message(&sender.profile, &packed, &msg_id, false, false)
        .await
        .expect("direct delivery accepted");
}

/// The traffic events of the `monitor/event` 0.4 batches `watcher` receives:
/// until one satisfies `wanted` and a short while after (so a stray event
/// would be seen), or until `deadline`.
async fn events_v0_4(
    env: &TestEnvironment,
    watcher: &TestUser,
    wanted: impl Fn(&Value) -> bool,
    deadline: Duration,
) -> Vec<Value> {
    let mut until = tokio::time::Instant::now() + deadline;
    let mut found = false;
    let mut events = Vec::new();
    while tokio::time::Instant::now() < until {
        let next = env
            .atm
            .message_pickup()
            .live_stream_next(&watcher.profile, Some(Duration::from_millis(500)), false)
            .await
            .expect("live stream");
        let Some((message, _)) = next else { continue };
        let Some(batch) = decode_monitor_event_v0_4(&message) else {
            continue;
        };
        for event in &batch.payload.events {
            let event = serde_json::to_value(event).unwrap();
            if !found && wanted(&event) {
                found = true;
                until = tokio::time::Instant::now() + Duration::from_millis(1500);
            }
            events.push(event);
        }
    }
    events
}

#[tokio::test]
async fn a_subscribe_0_3_tap_sees_each_arrival_classified() {
    let env = TestEnvironment::spawn_with_direct_delivery()
        .await
        .expect("environment");
    let alice = env.add_user("alice").await.expect("alice");
    let bob = env.add_user("bob").await.expect("bob");
    let admin = promoted(&env, "admin").await;

    let filter = serde_json::from_value(json!({ "dids": [bob.did_hash()] })).unwrap();
    let granted = env
        .atm
        .trust_tasks()
        .monitor_subscribe_v0_3(
            &admin.profile,
            &MonitorSubscription::new()
                .filter(filter)
                .envelopes([EnvelopeProtection::Classical])
                .lease_seconds(60),
        )
        .await
        .expect("admin subscribes at 0.3");
    let granted = serde_json::to_value(&granted).unwrap();
    assert_eq!(granted["filter"]["envelopes"], json!(["classical"]));

    send_direct(&env, &alice, &bob).await;

    let bob_hash = bob.did_hash();
    let events = events_v0_4(
        &env,
        &admin,
        |e| e["stage"] == "received" && e["to"] == bob_hash.as_str(),
        common::EVENT_WAIT,
    )
    .await;
    let received = events
        .iter()
        .find(|e| e["stage"] == "received" && e["to"] == bob_hash.as_str())
        .unwrap_or_else(|| panic!("the arrival is reported: {events:#?}"));
    assert_eq!(received["envelope"], "classical");
    assert!(received.get("pqKem").is_none(), "pqKem only with pqHybrid");
    // The filter passes classified events only: the stored step, which
    // carries no class, is not sent.
    for e in &events {
        assert_eq!(
            e["envelope"], "classical",
            "only what the filter selects: {e:#}"
        );
    }
}

#[tokio::test]
async fn stats_show_0_2_counts_arrivals_by_envelope() {
    let env = TestEnvironment::spawn_with_direct_delivery()
        .await
        .expect("environment");
    let alice = env.add_user("alice").await.expect("alice");
    let bob = env.add_user("bob").await.expect("bob");
    let admin = promoted(&env, "admin").await;

    let before = env
        .atm
        .trust_tasks()
        .stats_show_v0_2(&admin.profile)
        .await
        .expect("admin reads stats 0.2");
    let before = serde_json::to_value(&before).unwrap();
    send_direct(&env, &alice, &bob).await;
    let after = env
        .atm
        .trust_tasks()
        .stats_show_v0_2(&admin.profile)
        .await
        .expect("admin reads stats 0.2");
    let after = serde_json::to_value(&after).unwrap();

    let count = |v: &Value, class: &str| v["totals"]["receivedByEnvelope"][class].as_u64().unwrap();
    // Only the message alice sent bob is transit: the stats requests are
    // the mediator's own traffic, counted apart under `ext`.
    assert_eq!(
        count(&after, "classical"),
        count(&before, "classical") + 1,
        "the classical message is counted, and only it: {before:#} -> {after:#}"
    );
    assert_eq!(count(&after, "pqHybrid"), 0, "nothing here is hybrid");
    let own = |v: &Value| -> u64 {
        let own = &v["ext"]["com.affinidi.mediator"]["ownByEnvelope"];
        ["pqHybrid", "classical", "unencrypted", "unknown"]
            .iter()
            .map(|c| own[c].as_u64().expect("every class"))
            .sum()
    };
    assert!(
        own(&after) > own(&before),
        "the first stats request is the mediator's own traffic: {before:#} -> {after:#}"
    );

    // Whether the build can open hybrid envelopes depends on its
    // `post-quantum` feature; what it says must agree with itself.
    let pq = &after["postQuantum"];
    match pq["supported"].as_bool().expect("supported is required") {
        true => {
            assert_eq!(pq["kems"], json!(["mlkem768", "mlkem1024"]));
            assert!(
                pq["advertised"].is_array() && pq["acceptProfile"].is_boolean(),
                "{pq:#}"
            );
        }
        false => assert!(
            pq.get("kems").is_none_or(|k| k == &json!([])),
            "nothing to open without support: {pq:#}"
        ),
    }
    let by_kem = after["totals"]["receivedByPqKem"].as_object().unwrap();
    let kems = pq
        .get("kems")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        by_kem.len(),
        kems.len(),
        "a count for each set it can open, and no other"
    );
}
