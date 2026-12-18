//! The console against a live in-process mediator: connect as an identity,
//! discover the mode, operate, and watch traffic.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator_admin::{
    ConsoleError, Identity, MediatorConsole, Mode, MonitorFilter, MonitorUpdate, PurgeRequest,
    specs,
};
use affinidi_messaging_mediator_common::types::accounts::AccountType;
use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use serde_json::json;

async fn env() -> TestEnvironment {
    TestEnvironment::spawn_with_direct_delivery()
        .await
        .expect("environment")
}

fn identity(env: &TestEnvironment, user: &TestUser) -> Identity {
    Identity {
        alias: user.alias.clone(),
        did: user.did.clone(),
        secrets: user.secrets.clone(),
        mediator_did: Some(env.mediator.did().to_string()),
    }
}

async fn promote(env: &TestEnvironment, user: &TestUser, role: AccountType) {
    env.mediator
        .store()
        .account_set_role(&user.did_hash(), &role)
        .await
        .expect("promote");
}

async fn send(env: &TestEnvironment, from: &TestUser, to: &TestUser) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let msg = Message::build(
        uuid::Uuid::new_v4().to_string(),
        "https://didcomm.org/basicmessage/2.0/message".to_string(),
        json!({ "content": "hello from the console tests" }),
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

#[tokio::test(flavor = "multi_thread")]
async fn a_standard_account_manages_its_own_queue_and_reads_its_own_mail() {
    use specs::message::list::v0_1::Queue;

    let env = env().await;
    let alice = env.add_user("alice").await.expect("alice");
    let bob = env.add_user("bob").await.expect("bob");
    send(&env, &alice, &bob).await;
    send(&env, &alice, &bob).await;

    let console = MediatorConsole::connect(identity(&env, &bob))
        .await
        .expect("bob connects");
    assert_eq!(console.mode(), Mode::SelfService);
    assert!(console.capabilities().local);

    // Mediator-wide views are refused locally, before any request is sent.
    assert!(matches!(
        console.stats().await,
        Err(ConsoleError::NotPermitted(_))
    ));
    assert!(matches!(
        console.queue_status(Some(alice.did_hash()), None).await,
        Err(ConsoleError::NotPermitted(_))
    ));

    let page = console
        .messages(None, Queue::Receive, None, None, None)
        .await
        .expect("bob lists his queue");
    assert_eq!(page.messages.len(), 2);

    // Bob holds his own key, so the console opens the envelope locally.
    let inspected = console
        .inspect(None, &page.messages[0].msg_id.to_string())
        .await
        .expect("bob inspects his message");
    let (opened, _) = inspected.opened.expect("bob can decrypt his own mail");
    assert_eq!(opened.body["content"], "hello from the console tests");
}

/// A private SDK instance, as `MediatorConsole::connect` makes one.
async fn fresh_atm() -> affinidi_messaging_sdk::ATM {
    use affinidi_tdk_common::{TDKSharedState, config::TDKConfig};
    let tdk = TDKSharedState::new(TDKConfig::headless().expect("tdk config"))
        .await
        .expect("tdk");
    let config = affinidi_messaging_sdk::config::ATMConfig::builder()
        .build()
        .expect("atm config");
    affinidi_messaging_sdk::ATM::new(config, std::sync::Arc::new(tdk))
        .await
        .expect("atm")
}

#[tokio::test(flavor = "multi_thread")]
async fn the_connection_state_is_live_and_other_mail_is_handed_on() {
    use affinidi_messaging_mediator_admin::ConnState;

    let env = env().await;
    let alice = env.add_user("alice").await.expect("alice");
    let host = env.add_user("host").await.expect("host");

    let (tx, mut unclaimed) = tokio::sync::mpsc::channel(8);
    let console =
        MediatorConsole::connect_with_unclaimed(fresh_atm().await, identity(&env, &host), tx)
            .await
            .expect("host connects");

    let mut state = console
        .connection_state()
        .expect("the console runs a websocket");
    tokio::time::timeout(
        Duration::from_secs(10),
        state.wait_for(|s| *s == ConnState::Connected),
    )
    .await
    .expect("connected within ten seconds")
    .expect("state signal");

    // Mail for the console's DID that isn't a monitor batch reaches the
    // embedding application rather than vanishing.
    // (Other pushes, a pickup status say, may come first.)
    send(&env, &alice, &host).await;
    let message = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (message, _) = unclaimed.recv().await.expect("a message");
            if message.body["content"].is_string() {
                return message;
            }
        }
    })
    .await
    .expect("handed on within ten seconds");
    assert_eq!(message.body["content"], "hello from the console tests");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_previews_then_purges_only_what_the_preview_counted() {
    use specs::queue::purge::v0_1::Queue;

    let env = env().await;
    let alice = env.add_user("alice").await.expect("alice");
    let bob = env.add_user("bob").await.expect("bob");
    let op = env.add_user("operator").await.expect("operator");
    promote(&env, &op, AccountType::Admin).await;
    send(&env, &alice, &bob).await;
    send(&env, &alice, &bob).await;

    let console = MediatorConsole::connect(identity(&env, &op))
        .await
        .expect("operator connects");
    assert_eq!(console.mode(), Mode::Admin { root: false });
    // The version is read from the mediator's readyz probe at connect.
    let version = console
        .mediator_version()
        .expect("the mediator reports its version");
    assert_eq!(
        version.split('.').count(),
        3,
        "a major.minor.patch release: {version}"
    );
    assert!(console.serves_operations());
    console.stats().await.expect("admin reads stats");

    let request = PurgeRequest {
        target: Some(bob.did_hash()),
        queue: Queue::Receive,
        peer: Some(alice.did_hash()),
        older_than_seconds: None,
    };

    let plan = console
        .purge_preview(request.clone())
        .await
        .expect("preview");
    assert_eq!(plan.matched, 2);

    // A message that arrives between the preview and the confirmation is
    // not what the user confirmed, so it stays. The purge is pinned to the
    // preview's instant with a safety margin for the request's transit
    // (PURGE_TRANSIT_MARGIN_SECS), so the two counted messages, stored
    // within that margin before the preview, are spared as well: the pin
    // only ever removes fewer than were counted. (Which counted messages
    // older than the margin are removed is covered by purge.rs's tests.)
    send(&env, &alice, &bob).await;
    let done = console.purge(plan).await.expect("purge");
    assert_eq!(
        done.purged, 0,
        "nothing newer than preview minus the margin"
    );

    let left = console.purge_preview(request).await.expect("preview again");
    assert_eq!(left.matched, 3, "the newer message is still queued");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_watches_traffic_through_a_monitor_feed() {
    let env = env().await;
    let alice = env.add_user("alice").await.expect("alice");
    let bob = env.add_user("bob").await.expect("bob");
    let op = env.add_user("operator").await.expect("operator");
    promote(&env, &op, AccountType::Admin).await;

    let console = MediatorConsole::connect(identity(&env, &op))
        .await
        .expect("operator connects");
    let filter: MonitorFilter =
        serde_json::from_value(json!({ "dids": [bob.did_hash()] })).unwrap();
    let mut feed = console.monitor(filter).await.expect("monitor");

    send(&env, &alice, &bob).await;

    let bob_hash = bob.did_hash();
    let seen = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(update) = feed.next().await {
            if let MonitorUpdate::Events { events, .. } = update {
                for e in events {
                    let e = serde_json::to_value(e).unwrap();
                    if e["stage"] == "stored" && e["to"] == bob_hash.as_str() {
                        return Some(e);
                    }
                }
            }
        }
        None
    })
    .await
    .expect("an event within ten seconds")
    .expect("a stored event for bob");
    assert_eq!(seen["from"], alice.did_hash().as_str());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_root_admin_changes_a_limit_and_an_admin_is_told_it_cannot() {
    let env = env().await;
    let root = env.add_user("root").await.expect("root");
    let admin = env.add_user("admin").await.expect("admin");
    promote(&env, &root, AccountType::RootAdmin).await;
    promote(&env, &admin, AccountType::Admin).await;

    let console = MediatorConsole::connect(identity(&env, &root))
        .await
        .expect("root connects");
    assert!(console.can_patch_config());
    let mut overrides = serde_json::Map::new();
    overrides.insert("limits.listed_messages".into(), json!(50));
    let answer =
        serde_json::to_value(console.patch_config(overrides).await.expect("patch")).unwrap();
    assert_eq!(answer["applied"], json!(["limits.listed_messages"]));

    let console = MediatorConsole::connect(identity(&env, &admin))
        .await
        .expect("admin connects");
    assert!(!console.can_patch_config());
    let mut overrides = serde_json::Map::new();
    overrides.insert("limits.listed_messages".into(), json!(40));
    assert!(matches!(
        console.patch_config(overrides).await,
        Err(ConsoleError::NotPermitted(_))
    ));
    assert!(matches!(
        console.reload_config().await,
        Err(ConsoleError::NotPermitted(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_adds_and_removes_accounts_and_edits_an_access_list() {
    use specs::account::add::v0_2::AccountType as NewRole;

    let env = env().await;
    let alice = env.add_user("alice").await.expect("alice");
    let bob = env.add_user("bob").await.expect("bob");
    let op = env.add_user("operator").await.expect("operator");
    promote(&env, &op, AccountType::Admin).await;

    let console = MediatorConsole::connect(identity(&env, &op))
        .await
        .expect("operator connects");

    // An account the mediator has not seen: added, read, removed.
    let stranger = affinidi_messaging_mediator_admin::account_hash("did:example:stranger");
    let added = console
        .add_account(stranger.clone(), NewRole::Standard, None)
        .await
        .expect("add an account");
    assert_eq!(added.did.as_str(), stranger);
    // Only a rootAdmin may create a privileged one: refused before sending.
    assert!(matches!(
        console
            .add_account(stranger.clone(), NewRole::Admin, None)
            .await,
        Err(ConsoleError::NotPermitted(_))
    ));
    let acls = console
        .acls(vec![stranger.clone(), alice.did_hash()])
        .await
        .expect("acl/get");
    assert_eq!(acls.entries.len(), 2, "{acls:?}");
    assert!(
        console
            .remove_account(Some(stranger.clone()))
            .await
            .expect("remove")
    );

    // Bob's access list: alice added, listed, checked, removed.
    let target = Some(bob.did_hash());
    let changed = console
        .update_access_list(target.clone(), false, vec![alice.did_hash()], vec![])
        .await
        .expect("access-list/update");
    assert_eq!(changed.access_list_count, 1);
    let listed = console
        .access_list(target.clone(), None, Some(10), None)
        .await
        .expect("access-list/list");
    assert_eq!(listed.entries.len(), 1);
    assert_eq!(listed.entries[0].as_str(), alice.did_hash());
    let member = console
        .access_list(target.clone(), None, None, Some(vec![op.did_hash()]))
        .await
        .expect("membership check");
    assert!(member.entries.is_empty(), "the operator is not on it");
    let changed = console
        .update_access_list(target.clone(), false, vec![], vec![alice.did_hash()])
        .await
        .expect("remove the entry");
    assert_eq!(changed.access_list_count, 0);

    // More than one update's worth (100 entries) is sent in batches and
    // answered as one change.
    let many: Vec<String> = (0..150)
        .map(|i| sha256::digest(format!("did:example:batch-{i}")))
        .collect();
    let changed = console
        .update_access_list(target.clone(), false, many.clone(), vec![])
        .await
        .expect("150 entries in two updates");
    assert_eq!(changed.added.len(), 150);
    assert_eq!(changed.access_list_count, 150);
    let changed = console
        .update_access_list(target, true, many[..30].to_vec(), many[..90].to_vec())
        .await
        .expect("clear, add 30, remove 90");
    assert_eq!(changed.added.len(), 30);
    assert_eq!(changed.removed.len(), 30);
    assert_eq!(changed.access_list_count, 0);

    // A standard account can't touch another account's list, and one that
    // may not manage its own is told so without a round trip.
    let bob_console = MediatorConsole::connect(identity(&env, &bob))
        .await
        .expect("bob connects");
    assert!(matches!(
        bob_console
            .access_list(Some(alice.did_hash()), None, None, None)
            .await,
        Err(ConsoleError::NotPermitted(_))
    ));
    if !bob_console.capabilities().self_manage_list {
        assert!(matches!(
            bob_console
                .update_access_list(None, false, vec![alice.did_hash()], vec![])
                .await,
            Err(ConsoleError::NotPermitted(_))
        ));
    }
    bob_console
        .access_list(None, None, None, None)
        .await
        .expect("bob reads his own list");
}

/// `requirePq` and the other account members travel in one
/// `messaging/account/update` 0.3 request: applied together, and a change the
/// console refuses leaves `requirePq` as it was.
#[tokio::test(flavor = "multi_thread")]
async fn require_pq_saves_with_a_role_change_in_one_update() {
    use specs::account::update::v0_2::AccountType as Role;

    let env = env().await;
    let bob = env.add_user("bob").await.expect("bob");
    let root = env.add_user("root").await.expect("root");
    let admin = env.add_user("admin").await.expect("admin");
    promote(&env, &root, AccountType::RootAdmin).await;
    promote(&env, &admin, AccountType::Admin).await;
    let target = Some(bob.did_hash());

    let console = MediatorConsole::connect(identity(&env, &root))
        .await
        .expect("root connects");
    assert!(console.serves_require_pq());
    assert_eq!(
        console.require_pq_of(target.clone()).await.expect("get"),
        Some(false)
    );
    let on = console
        .update_account_with_require_pq(target.clone(), Some(Role::Standard), None, None, true)
        .await
        .expect("role and requirePq in one update");
    assert!(on);
    assert_eq!(
        console.require_pq_of(target.clone()).await.expect("get"),
        Some(true)
    );

    // An admin may not grant a privileged role: the whole update is refused
    // before it is sent, so requirePq is not turned off either.
    let console = MediatorConsole::connect(identity(&env, &admin))
        .await
        .expect("admin connects");
    assert!(matches!(
        console
            .update_account_with_require_pq(target.clone(), Some(Role::Admin), None, None, false)
            .await,
        Err(ConsoleError::NotPermitted(_))
    ));
    assert_eq!(
        console.require_pq_of(target).await.expect("get"),
        Some(true)
    );
}
