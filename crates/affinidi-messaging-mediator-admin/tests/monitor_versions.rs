//! The console's live monitor and statistics against a live in-process
//! mediator, at every version: `monitor/subscribe` 0.3 carries traffic with
//! each arrival's envelope class and, opted in, mux membership (read as
//! `monitor/event` 0.4). A mediator that refuses a version as an unsupported
//! type — as one that predates it does — is asked again a version lower,
//! down to 0.1 for traffic only, and its traffic still arrives.
//! `stats/show` 0.2 falls back to 0.1 the same way.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator_admin::{
    ConsoleError, Identity, MediatorConsole, MonitorFeed, MonitorFilter, MonitorUpdate,
};
use affinidi_messaging_mediator_common::types::accounts::AccountType;
use affinidi_messaging_sdk::protocols::mux::{MuxCapability, sign_grant};
use affinidi_messaging_sdk::protocols::trust_tasks::MonitorSubscription;
use affinidi_messaging_sdk::tasks::messaging::{monitor, stats};
use affinidi_messaging_test_mediator::{TestEnvironment, TestMediator, TestUser};
use serde_json::{Value, json};
use tokio::time::timeout;
use trust_tasks_rs::Payload as _;

/// A mediator that serves every task version but those in `withhold`, which
/// it refuses as unsupported types, as one that predates them would.
async fn env(withhold: &[&'static str]) -> TestEnvironment {
    let mut builder = TestMediator::builder()
        .mux_enabled(true)
        .local_direct_delivery(true, false);
    if !withhold.is_empty() {
        builder = builder.withhold_task_types(withhold.iter().copied());
    }
    let mediator = builder.spawn().await.expect("spawn mediator");
    TestEnvironment::new(mediator).await.expect("environment")
}

fn identity(env: &TestEnvironment, user: &TestUser) -> Identity {
    Identity {
        alias: user.alias.clone(),
        did: user.did.clone(),
        secrets: user.secrets.clone(),
        mediator_did: Some(env.mediator.did().to_string()),
    }
}

async fn admin(env: &TestEnvironment) -> (TestUser, MediatorConsole) {
    let op = env.add_user("operator").await.expect("operator");
    env.mediator
        .store()
        .account_set_role(&op.did_hash(), &AccountType::Admin)
        .await
        .expect("promote");
    let console = MediatorConsole::connect(identity(env, &op))
        .await
        .expect("operator connects");
    (op, console)
}

async fn send(env: &TestEnvironment, from: &TestUser, to: &TestUser) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let msg = Message::build(
        uuid::Uuid::new_v4().to_string(),
        "https://didcomm.org/basicmessage/2.0/message".to_string(),
        json!({ "content": "hello from the monitor version tests" }),
    )
    .to(to.did.clone())
    .from(from.did.clone())
    .created_time(now)
    .expires_time(now + 600)
    .finalize();
    let id = msg.id.clone();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, &to.did, Some(&from.did), Some(&from.did))
        .await
        .expect("pack");
    env.atm
        .send_message(&from.profile, &packed, &id, false, false)
        .await
        .expect("send");
}

/// What a feed has yielded, as JSON.
#[derive(Default, Debug)]
struct Seen {
    traffic: Vec<Value>,
    membership: Vec<Value>,
}

/// Read `feed` until `done` holds over what it has yielded.
async fn read_until(feed: &mut MonitorFeed, done: impl Fn(&Seen) -> bool) -> Seen {
    let mut seen = Seen::default();
    let read = timeout(Duration::from_secs(10), async {
        while !done(&seen) {
            match feed.next().await.expect("the feed is open") {
                MonitorUpdate::Events { events, .. } => seen
                    .traffic
                    .extend(events.into_iter().map(|e| serde_json::to_value(e).unwrap())),
                MonitorUpdate::Membership { events, .. } => seen
                    .membership
                    .extend(events.into_iter().map(|e| serde_json::to_value(e).unwrap())),
                MonitorUpdate::Ended(reason) => panic!("feed ended: {reason}"),
                _ => {}
            }
        }
    })
    .await;
    assert!(read.is_ok(), "the feed yielded only {seen:#?}");
    seen
}

fn stored_for(seen: &Seen, to: &str, from: &str) -> bool {
    seen.traffic
        .iter()
        .any(|e| e["stage"] == "stored" && e["to"] == to && e["from"] == from)
}

fn attached(seen: &Seen, member: &str) -> bool {
    seen.membership
        .iter()
        .any(|e| e["change"] == "attached" && e["member"] == member && e["reason"] == "grant")
}

const SUBSCRIBE_V0_3: &str = monitor::subscribe::v0_3::Payload::TYPE_URI;
#[allow(deprecated)]
const SUBSCRIBE_V0_2: &str = monitor::subscribe::v0_2::Payload::TYPE_URI;

fn received_for(seen: &Seen, to: &str) -> Option<Value> {
    seen.traffic
        .iter()
        .find(|e| e["stage"] == "received" && e["to"] == to)
        .cloned()
}

#[tokio::test(flavor = "multi_thread")]
async fn at_subscribe_0_3_a_feed_carries_traffic_envelopes_and_membership() {
    let env = env(&[]).await;
    let (_op, console) = admin(&env).await;
    let alice = env.add_user("alice").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();
    let device = env.add_user("device").await.unwrap();
    let work = env.add_user("work").await.unwrap();

    let filter: MonitorFilter =
        serde_json::from_value(json!({ "dids": [bob.did_hash()] })).unwrap();
    let mut feed = console
        .monitor_with(filter, Some(serde_json::from_value(json!({})).unwrap()))
        .await
        .expect("a 0.3 feed with membership");
    assert!(feed.membership().is_some(), "mux is on: membership is sent");
    assert!(
        feed.reports_envelopes(),
        "0.3: each arrival's class is reported"
    );

    // Traffic: alice writes to bob.
    send(&env, &alice, &bob).await;
    // Membership: work grants the device's mux connection.
    env.atm
        .profile_enable_mux_websocket(&device.profile)
        .await
        .expect("mux websocket");
    let (grant, _) = sign_grant(
        &env.atm,
        &work.did,
        &device.did,
        env.mediator.did(),
        &[MuxCapability::Receive, MuxCapability::Pickup],
        0,
        3600,
    )
    .await
    .expect("sign grant");
    env.atm
        .trust_tasks()
        .mux_grant(&device.profile, vec![grant])
        .await
        .expect("mux_grant");

    let (bob_hash, alice_hash, work_hash) = (bob.did_hash(), alice.did_hash(), work.did_hash());
    let seen = read_until(&mut feed, |s| {
        stored_for(s, &bob_hash, &alice_hash)
            && attached(s, &work_hash)
            && received_for(s, &bob_hash).is_some()
    })
    .await;
    // The test users publish X25519 keys only: authcrypt is classical.
    let received = received_for(&seen, &bob_hash).unwrap();
    assert_eq!(received["envelope"], "classical", "{received:#}");
    assert!(received.get("pqKem").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_feed_filtered_by_envelope_sees_only_that_class() {
    let env = env(&[]).await;
    let (_op, console) = admin(&env).await;
    let alice = env.add_user("alice").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();

    let filter: MonitorFilter =
        serde_json::from_value(json!({ "dids": [bob.did_hash()], "envelopes": ["classical"] }))
            .unwrap();
    let mut feed = console.monitor(filter).await.expect("a 0.3 feed");
    assert_eq!(
        serde_json::to_value(feed.filter()).unwrap()["envelopes"],
        json!(["classical"]),
        "the grant's filter keeps the classes"
    );
    send(&env, &alice, &bob).await;
    let bob_hash = bob.did_hash();
    let seen = read_until(&mut feed, |s| received_for(s, &bob_hash).is_some()).await;
    // Only classified events pass: the stored step, which carries no class,
    // is not sent.
    for e in &seen.traffic {
        assert_eq!(e["envelope"], "classical", "{e:#}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mediator_without_subscribe_0_3_is_watched_at_0_2() {
    let env = env(&[SUBSCRIBE_V0_3]).await;
    let (_op, console) = admin(&env).await;
    let alice = env.add_user("alice").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();

    // The release is current, so 0.3 is asked first and refused.
    assert!(console.serves_envelope_reporting());

    // A filter by envelope class needs 0.3: refused, not quietly widened.
    let by_class: MonitorFilter =
        serde_json::from_value(json!({ "envelopes": ["classical"] })).unwrap();
    let refused = console.monitor(by_class).await;
    assert!(
        matches!(&refused, Err(ConsoleError::Refused { code, .. })
            if code.ends_with("unsupportedType")),
        "{:?}",
        refused.err()
    );

    let filter: MonitorFilter =
        serde_json::from_value(json!({ "dids": [bob.did_hash()] })).unwrap();
    let mut feed = console
        .monitor_with(filter, Some(serde_json::from_value(json!({})).unwrap()))
        .await
        .expect("a 0.2 feed, with membership");
    assert!(!feed.reports_envelopes(), "0.2 reports no class");
    assert!(feed.membership().is_some(), "0.2 still carries membership");

    send(&env, &alice, &bob).await;
    let bob_hash = bob.did_hash();
    let seen = read_until(&mut feed, |s| received_for(s, &bob_hash).is_some()).await;
    assert!(
        seen.traffic.iter().all(|e| e.get("envelope").is_none()),
        "{seen:#?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stats_carry_envelope_counts_and_fall_back_to_0_1() {
    let env = env(&[]).await;
    let (_op, console) = admin(&env).await;
    let stats = console.stats().await.expect("stats 0.2");
    assert!(stats.totals.received_by_envelope.is_some(), "{stats:?}");
    assert!(stats.post_quantum.is_some(), "{stats:?}");

    let older = env_stats_v0_1().await;
    let (_op, console) = admin(&older).await;
    let stats = console.stats().await.expect("stats 0.1, read as 0.2");
    assert!(stats.totals.received_by_envelope.is_none());
    assert!(stats.post_quantum.is_none(), "unknown, not unsupported");
    assert!(!stats.version.to_string().is_empty());
}

async fn env_stats_v0_1() -> TestEnvironment {
    env(&[stats::show::v0_2::Payload::TYPE_URI]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mediator_without_subscribe_0_2_is_watched_at_0_1_with_traffic_only() {
    let env = env(&[SUBSCRIBE_V0_3, SUBSCRIBE_V0_2]).await;
    let (op, console) = admin(&env).await;
    let alice = env.add_user("alice").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();

    // The mediator's release is current, so the console asks at 0.3, then
    // 0.2: the fallback below is the runtime one, on the mediator's refusals.
    assert!(console.serves_mux_admin());
    // That refusal is real: 0.2 asked directly is an unsupported type.
    #[allow(deprecated)]
    let refused = env
        .atm
        .trust_tasks()
        .monitor_subscribe_with(&op.profile, &MonitorSubscription::new())
        .await
        .expect_err("0.2 is withheld");
    assert!(
        matches!(
            refused.refusal_code(),
            Some("unsupportedType" | "unsupportedVersion")
        ) || refused
            .mediator_code()
            .is_some_and(|c| c.ends_with("protocol.trust_task.unsupported")),
        "{refused:?}"
    );

    // Membership needs 0.2, so asking for it is refused, not quietly
    // dropped.
    let membership = console
        .monitor_with(
            serde_json::from_value(json!({})).unwrap(),
            Some(serde_json::from_value(json!({})).unwrap()),
        )
        .await;
    assert!(
        matches!(&membership, Err(ConsoleError::Refused { code, .. })
            if code.ends_with("unsupportedType")),
        "{:?}",
        membership.err()
    );

    // A traffic-only feed falls back to 0.1 and still sees traffic.
    let filter: MonitorFilter =
        serde_json::from_value(json!({ "dids": [bob.did_hash()] })).unwrap();
    let mut feed = console.monitor(filter).await.expect("a 0.1 feed");
    assert!(feed.membership().is_none(), "0.1 carries no membership");
    assert_eq!(
        serde_json::to_value(feed.filter()).unwrap()["dids"],
        json!([bob.did_hash()]),
        "the 0.1 grant's filter reads back"
    );

    send(&env, &alice, &bob).await;
    let (bob_hash, alice_hash) = (bob.did_hash(), alice.did_hash());
    let seen = read_until(&mut feed, |s| stored_for(s, &bob_hash, &alice_hash)).await;
    assert!(seen.membership.is_empty(), "{seen:#?}");
}
