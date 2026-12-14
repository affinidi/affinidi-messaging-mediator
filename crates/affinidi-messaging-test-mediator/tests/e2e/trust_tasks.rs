//! End-to-end Trust Tasks round-trip: the SDK sends a `messaging/ping` Trust Task
//! to a live mediator over the DIDComm binding envelope; the mediator consumes it
//! through the Trust Tasks framework and returns a typed `ping` response.
//!
//! Exercises the whole path — `atm.trust_tasks().ping()` → pack + `/inbound` →
//! the mediator's `trust_tasks` consumer → response → the SDK's typed reply — over
//! a real in-process HTTP mediator (memory backend, no Redis).

// Exercises the 0.1 `messaging/*` tasks the mediator serves; `trust-tasks-rs`
// 0.35 marks them superseded (dtgwg-trust-tasks-tf#921).
#![allow(deprecated)]

use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator::common::config::limits::LimitsConfig;
use affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE;
use affinidi_messaging_sdk::transports::SendMessageResponse;
use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use affinidi_secrets_resolver::secrets::KeyType;
use serde_json::json;
use trust_tasks_proof::affinidi::{SignOptions, sign_trust_task};
use uuid::Uuid;

#[tokio::test]
async fn ping_trust_task_round_trips_through_the_mediator() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    // Enable the WebSocket live-stream so the synchronous request/response
    // (`send_message` with wait) can correlate the reply by thread id.
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    let response = env
        .atm
        .trust_tasks()
        .ping(&alice.profile, Some("nonce-42".to_string()))
        .await
        .expect("alice pings the mediator via a Trust Task");

    // The mediator reports healthy, echoes the nonce, and advertises the protocols
    // it speaks — all from the typed response, no message inspection by the caller.
    assert_eq!(response.status.to_string(), "ok");
    assert_eq!(response.nonce.as_deref(), Some("nonce-42"));
    assert!(
        response.protocols.iter().flatten().any(|p| p == "didcomm"),
        "advertises DIDComm: {:?}",
        response.protocols
    );
    // TSP is advertised only by a mediator built with it (#196). With this
    // crate's `tsp` feature the mediator certainly has it; without, it may
    // still be unified in from elsewhere in the workspace.
    if cfg!(feature = "tsp") {
        assert!(
            response.protocols.iter().flatten().any(|p| p == "tsp"),
            "advertises TSP: {:?}",
            response.protocols
        );
    }
    assert!(
        response
            .protocols
            .iter()
            .flatten()
            .all(|p| p == "didcomm" || p == "tsp"),
        "advertises only protocols it serves: {:?}",
        response.protocols
    );
}

#[tokio::test]
async fn account_get_self_returns_the_callers_account() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    // Alice fetches her OWN account — self-authorized, no admin rights needed.
    let account = env
        .atm
        .trust_tasks()
        .account_get(&alice.profile, None)
        .await
        .expect("alice reads her own account");

    // Identity is carried as the mediator's account hash (a valid Vid per the
    // messaging spec's privacy note), and the decoded view matches a standard
    // allow-all account as minted by `add_user`.
    assert_eq!(account.did.as_str(), alice.did_hash().as_str());
    assert_eq!(account.account_type.to_string(), "standard");
    assert_eq!(account.acl.send_messages, Some(true));
    assert_eq!(account.acl.receive_messages, Some(true));
}

#[tokio::test]
async fn account_list_denies_a_non_admin() {
    // `account/list` is admin-only. A standard account must be refused — the
    // mediator returns an error rather than leaking the account listing.
    //
    // (The admin happy-path listing isn't exercised here: an `add_admin` identity
    // authenticates by DID resolution but isn't a streaming-registered account, so
    // the synchronous WebSocket response path can't be established on the in-memory
    // harness. The account view itself round-trips end-to-end via the `account/get`
    // test above — `account/list` reuses the very same mapping.)
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    let denied = env
        .atm
        .trust_tasks()
        .account_list(&alice.profile, None, None, None)
        .await;
    assert!(denied.is_err(), "a non-admin must not list accounts");
}

#[tokio::test]
async fn account_update_queue_limits_self_applies_caps_and_persists() {
    use affinidi_messaging_sdk::tasks::messaging::account::update::v0_2::QueueLimits;

    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    // Alice self-manages her queue limits (allow_all), so ordinary values apply.
    let updated = env
        .atm
        .trust_tasks()
        .account_update(
            &alice.profile,
            None,
            None,
            None,
            Some(
                QueueLimits::builder()
                    .send_queue_limit(Some(42))
                    .receive_queue_limit(Some(99))
                    .try_into()
                    .expect("QueueLimits has no required member"),
            ),
        )
        .await
        .expect("alice changes her own queue limits");
    let q = updated.queue_limits.expect("queue limits present");
    assert_eq!(q.send_queue_limit, Some(42));
    assert_eq!(q.receive_queue_limit, Some(99));

    // But she may not switch a limit off. `-1` (unlimited) is admin-only: it is
    // below every maximum, so it would slip past the cap applied below and leave
    // her queue gate inert. This asserted the opposite until FTL-31106 — the
    // whole bug was that it passed.
    let refused = env
        .atm
        .trust_tasks()
        .account_update(
            &alice.profile,
            None,
            None,
            None,
            Some(
                QueueLimits::builder()
                    .receive_queue_limit(Some(-1))
                    .try_into()
                    .expect("QueueLimits has no required member"),
            ),
        )
        .await;
    assert!(
        refused.is_err(),
        "a standard account must not set its own queue limit to unlimited"
    );

    // Refused means refused: the earlier value still stands.
    let after = env
        .atm
        .trust_tasks()
        .account_get(&alice.profile, None)
        .await
        .expect("re-read alice's account after the refusal");
    assert_eq!(
        after.queue_limits.and_then(|q| q.receive_queue_limit),
        Some(99),
        "a refused update must not have changed the stored limit"
    );

    // Persisted across a fresh read.
    let account = env
        .atm
        .trust_tasks()
        .account_get(&alice.profile, None)
        .await
        .expect("re-read alice's account");
    assert_eq!(
        account.queue_limits.and_then(|q| q.send_queue_limit),
        Some(42)
    );

    // A standard account's request above the hard maximum is capped.
    //
    // The maximum is read from the mediator's own default config rather than
    // written here as a literal: this assertion previously pinned 1000, and
    // silently became a no-op assertion about an *accepted* value the moment
    // the default moved. Asking for `hard + 1` keeps the request above the cap
    // whatever the cap becomes.
    // `i64` to match the wire type; the config carries it as `i32`.
    let hard = i64::from(LimitsConfig::default().queued_send_messages_hard);
    let capped = env
        .atm
        .trust_tasks()
        .account_update(
            &alice.profile,
            None,
            None,
            None,
            Some(
                QueueLimits::builder()
                    .send_queue_limit(Some(hard + 1))
                    .try_into()
                    .expect("QueueLimits has no required member"),
            ),
        )
        .await
        .expect("over-limit request is accepted but capped");
    assert_eq!(
        capped.queue_limits.and_then(|q| q.send_queue_limit),
        Some(hard),
        "a standard account is capped at the hard maximum"
    );
}

#[tokio::test]
async fn account_remove_self_removes_the_account() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    // Sanity: alice's account exists.
    env.atm
        .trust_tasks()
        .account_get(&alice.profile, None)
        .await
        .expect("alice's account exists before removal");

    // Alice removes her own account (self-authorized); the store reports a record
    // was removed. (We don't assert a follow-up read fails: the mediator
    // re-registers the sender's account on her next authenticated request, so alice
    // sending anything else would re-create it — the removal itself is the contract.)
    let removed = env
        .atm
        .trust_tasks()
        .account_remove(&alice.profile, None)
        .await
        .expect("alice removes her own account");
    assert!(removed, "a record should have been removed");
}

#[tokio::test]
async fn account_update_role_denies_a_non_admin() {
    use affinidi_messaging_sdk::tasks::messaging::account::update::v0_2::AccountType;

    // A role change through `account/update` is admin-only. A standard account
    // must be refused.
    // (The admin happy-path — promotion/demotion across the admin set — isn't driven
    // here: an admin authenticates by DID resolution but isn't a streaming-registered
    // account, so the synchronous WebSocket response can't be established on the
    // in-memory harness. The handler is a faithful port of the legacy admin-set logic.)
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");
    let bob = env.add_user("bob").await.expect("add bob");

    let denied = env
        .atm
        .trust_tasks()
        .account_update(
            &alice.profile,
            Some(bob.did_hash()),
            Some(AccountType::Admin),
            None,
            None,
        )
        .await;
    assert!(denied.is_err(), "a non-admin must not change account types");
}

#[tokio::test]
async fn acl_get_self_returns_the_decoded_acl() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    let page = env
        .atm
        .trust_tasks()
        .acl_get(&alice.profile, vec![alice.did_hash()])
        .await
        .expect("alice reads her own ACL");

    assert!(
        page.unknown.as_deref().unwrap_or_default().is_empty(),
        "alice's account is known"
    );
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].did.as_str(), alice.did_hash());
    // add_user grants allow_all → the decoded flags reflect it.
    assert_eq!(page.entries[0].acl.send_messages, Some(true));
    assert_eq!(page.entries[0].acl.receive_messages, Some(true));
}

#[tokio::test]
async fn account_update_refuses_the_whole_update_when_a_queue_limit_is_refused() {
    use affinidi_messaging_sdk::tasks::messaging::account::update::v0_2::{
        MediatorAcl, QueueLimits,
    };

    // `account/update` carries several members and applies them in order —
    // capabilities, then queue limits, then the role. A member the caller may not
    // set has to be caught *before* any of them is written, or a refused request
    // leaves the account half-updated and audited that way, with no response
    // document to tell the caller which half landed.
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    // `anon_receive` starts true (allow_all) and alice may self-manage it.
    let before = env
        .atm
        .trust_tasks()
        .account_get(&alice.profile, None)
        .await
        .expect("read alice's account");
    assert_eq!(before.acl.anon_receive, Some(true));

    // One request: a capability she may change, and a limit she may not.
    let acl: MediatorAcl = MediatorAcl::builder()
        .anon_receive(Some(false))
        .try_into()
        .expect("MediatorAcl has no required member");
    let refused = env
        .atm
        .trust_tasks()
        .account_update(
            &alice.profile,
            None,
            None,
            Some(acl),
            Some(
                QueueLimits::builder()
                    .send_queue_limit(Some(-1))
                    .try_into()
                    .expect("QueueLimits has no required member"),
            ),
        )
        .await;
    assert!(
        refused.is_err(),
        "the unlimited queue limit must be refused"
    );

    // The capability must be untouched: all of the update, or none of it.
    let after = env
        .atm
        .trust_tasks()
        .account_get(&alice.profile, None)
        .await
        .expect("re-read alice's account");
    assert_eq!(
        after.acl.anon_receive,
        Some(true),
        "a refused update must not have applied its ACL member"
    );
}

#[tokio::test]
async fn account_update_acl_denies_a_non_admin() {
    use affinidi_messaging_sdk::tasks::messaging::account::update::v0_2::MediatorAcl;

    // A non-admin may set its *own* ACL (self-service, covered below), but never
    // another account's. (The reverse mapping is covered by the mediator's
    // `acl_reverse_map_round_trips` unit test.)
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");
    let bob = env.add_user("bob").await.expect("add bob");

    let acl: MediatorAcl = MediatorAcl::builder()
        .blocked(Some(true))
        .try_into()
        .expect("MediatorAcl has no required member");
    let denied = env
        .atm
        .trust_tasks()
        .account_update(&alice.profile, Some(bob.did_hash()), None, Some(acl), None)
        .await;
    assert!(denied.is_err(), "a non-admin must not set ACLs");
}

/// A standard account connected with a live stream, promoted to `Admin` in
/// the store before it authenticates (as `mediator_ops.rs` does).
async fn with_admin(env: &TestEnvironment) -> affinidi_messaging_test_mediator::TestUser {
    use affinidi_messaging_mediator_common::types::accounts::AccountType;

    let admin = env.add_user("operator").await.expect("add operator");
    env.mediator
        .store()
        .account_set_role(&admin.did_hash(), &AccountType::Admin)
        .await
        .expect("promote operator to admin");
    env.atm
        .profile_add(&admin.profile, true)
        .await
        .expect("enable websocket for the admin");
    admin
}

#[tokio::test]
async fn account_add_is_refused_for_a_non_admin() {
    use affinidi_messaging_sdk::tasks::messaging::account::add::v0_2::AccountType;

    // The fixture defaults to `ExplicitDeny`; adding accounts is still an
    // admin task there.
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    let new_hash = "tt-add-by-non-admin".to_string();
    let denied = env
        .atm
        .trust_tasks()
        .account_add(
            &alice.profile,
            new_hash.clone(),
            AccountType::Standard,
            None,
        )
        .await;
    assert!(denied.is_err(), "a non-admin must not add accounts");
    assert!(
        !env.mediator
            .store()
            .account_exists(&new_hash)
            .await
            .expect("account_exists"),
        "no account is created"
    );
}

#[tokio::test]
async fn account_add_by_an_admin_creates_a_standard_account() {
    use affinidi_messaging_sdk::tasks::messaging::account::add::v0_2::AccountType;

    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");
    let admin = with_admin(&env).await;

    let new_hash = "tt-add-standard-account".to_string();
    let account = env
        .atm
        .trust_tasks()
        .account_add(
            &admin.profile,
            new_hash.clone(),
            AccountType::Standard,
            None,
        )
        .await
        .expect("the admin adds a new standard account");

    assert_eq!(account.did.as_str(), new_hash);
    assert_eq!(account.account_type.to_string(), "standard");
}

#[tokio::test]
async fn account_add_leaves_an_existing_account_unchanged() {
    use affinidi_messaging_mediator_common::types::accounts::AccountType as StoreType;
    use affinidi_messaging_sdk::tasks::messaging::account::add::v0_2::AccountType;

    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");
    let admin = with_admin(&env).await;
    let bob = env.add_user("bob").await.expect("add bob");
    let store = env.mediator.store();
    store
        .account_set_role(&bob.did_hash(), &StoreType::Admin)
        .await
        .expect("make bob an admin");
    let before = store
        .account_get(&bob.did_hash())
        .await
        .expect("account_get")
        .expect("bob has an account");

    let refused = env
        .atm
        .trust_tasks()
        .account_add(&admin.profile, bob.did_hash(), AccountType::Standard, None)
        .await
        .expect_err("adding an existing account is refused");
    assert!(
        format!("{refused:?}").contains("alreadyExists"),
        "refused as already existing: {refused:?}"
    );

    let after = store
        .account_get(&bob.did_hash())
        .await
        .expect("account_get")
        .expect("bob still has an account");
    assert_eq!(after._type, StoreType::Admin, "role unchanged");
    assert_eq!(after.acls, before.acls, "ACLs unchanged");
}

#[tokio::test]
async fn account_add_denies_a_non_admin_creating_an_admin() {
    use affinidi_messaging_sdk::tasks::messaging::account::add::v0_2::AccountType;

    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    let denied = env
        .atm
        .trust_tasks()
        .account_add(
            &alice.profile,
            "tt-add-admin-attempt".to_string(),
            AccountType::Admin,
            None,
        )
        .await;
    assert!(
        denied.is_err(),
        "a non-admin must not create an admin account"
    );
}

#[tokio::test]
async fn access_list_self_lifecycle() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");
    let bob = env.add_user("bob").await.expect("add bob");
    let carol = env.add_user("carol").await.expect("add carol");

    // Add bob + carol to alice's own access list (allow_all grants self-manage).
    let added = env
        .atm
        .trust_tasks()
        .access_list_update(
            &alice.profile,
            None,
            false,
            vec![bob.did_hash(), carol.did_hash()],
            vec![],
        )
        .await
        .expect("add to access list");
    assert_eq!(added.added.len(), 2);
    assert_eq!(added.access_list_count, 2);

    // Membership filter (the retired access-list/get): bob is present, an unknown
    // hash is absent from the filtered entries.
    let got = env
        .atm
        .trust_tasks()
        .access_list_list(
            &alice.profile,
            None,
            None,
            None,
            Some(vec![bob.did_hash(), "not-in-the-list".to_string()]),
        )
        .await
        .expect("query access list membership");
    assert!(got.entries.iter().any(|v| v.as_str() == bob.did_hash()));
    assert!(!got.entries.iter().any(|v| v.as_str() == "not-in-the-list"));
    assert_eq!(got.access_list_count, 2, "count stays the whole-list total");

    // List: both entries, single page.
    let listed = env
        .atm
        .trust_tasks()
        .access_list_list(&alice.profile, None, None, None, None)
        .await
        .expect("list access list");
    assert_eq!(listed.access_list_count, 2);
    assert_eq!(listed.entries.len(), 2);
    assert!(listed.next_cursor.is_none());

    // Remove bob.
    let removed = env
        .atm
        .trust_tasks()
        .access_list_update(&alice.profile, None, false, vec![], vec![bob.did_hash()])
        .await
        .expect("remove from access list");
    assert_eq!(removed.removed.len(), 1);
    assert_eq!(removed.access_list_count, 1);

    // Clear.
    let cleared = env
        .atm
        .trust_tasks()
        .access_list_update(&alice.profile, None, true, vec![], vec![])
        .await
        .expect("clear access list");
    assert_eq!(cleared.access_list_count, 0);
}

/// One `access-list/update` names at most 100 entries, `add` and `remove`
/// together. Over that the whole request is refused with `malformedRequest`
/// and the list is left as it was — never truncated to the first 100.
/// Send one `messaging/access-list/update` for `user`'s own list exactly as
/// given, without the SDK's batching, and return the error it is refused with.
async fn raw_access_list_update(
    env: &TestEnvironment,
    user: &TestUser,
    add: Vec<String>,
    remove: Vec<String>,
) -> String {
    let mediator_did = env.mediator.did().to_string();
    let signing_key = user
        .secrets
        .iter()
        .find(|s| s.get_key_type() == KeyType::Ed25519)
        .expect("an Ed25519 signing key");
    let doc = json!({
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/messaging/access-list/update/0.1",
        "issuer": user.did,
        "recipient": mediator_did,
        "issuedAt": affinidi_time::format_rfc3339_secs(affinidi_time::now()).unwrap(),
        "payload": { "did": sha256::digest(&user.did), "add": add, "remove": remove },
    });
    let doc = sign_trust_task(&doc, signing_key, SignOptions::new())
        .await
        .expect("sign");
    let secs = affinidi_time::unix_seconds(affinidi_time::now()) as u64;
    let msg = Message::build(Uuid::new_v4().to_string(), ENVELOPE_TYPE.to_string(), doc)
        .to(mediator_did.clone())
        .from(user.did.clone())
        .created_time(secs)
        .expires_time(secs + 600)
        .finalize();
    let id = msg.id.clone();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, &mediator_did, Some(&user.did), None)
        .await
        .expect("authcrypt");
    match env
        .atm
        .send_message(&user.profile, &packed, &id, true, true)
        .await
    {
        Ok(SendMessageResponse::Message(reply)) => format!("{:#}", reply.body),
        Ok(other) => format!("{other:?}"),
        Err(e) => e.to_string(),
    }
}

#[tokio::test]
async fn access_list_update_is_capped_at_100_entries() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");
    let entries = |from: usize, n: usize| -> Vec<String> {
        (from..from + n)
            .map(|i| sha256::digest(format!("did:example:cap-{i}")))
            .collect()
    };
    let tasks = env.atm.trust_tasks();
    let update = |add: Vec<String>, remove: Vec<String>| {
        tasks.access_list_update(&alice.profile, None, false, add, remove)
    };
    // The SDK splits a change over 100 entries into several updates (SDK
    // 0.54.2), so an over-cap request is built and sent by hand.
    let refused_as_malformed = |error: String| {
        assert!(error.contains("malformedRequest"), "{error}");
    };
    let over_cap =
        |add: Vec<String>, remove: Vec<String>| raw_access_list_update(&env, &alice, add, remove);

    // Exactly 100 is accepted.
    let at_cap = update(entries(0, 100), vec![])
        .await
        .expect("100 entries are within the cap");
    assert_eq!(at_cap.added.len(), 100);
    assert_eq!(at_cap.access_list_count, 100);

    // 101 is refused whole, whichever list carries it; nothing is applied.
    refused_as_malformed(over_cap(entries(100, 101), vec![]).await);
    refused_as_malformed(over_cap(vec![], entries(0, 101)).await);
    // `add` and `remove` count together: 60 + 41 is over.
    refused_as_malformed(over_cap(entries(100, 60), entries(0, 41)).await);

    let listed = tasks
        .access_list_list(&alice.profile, None, None, None, None)
        .await
        .expect("list access list");
    assert_eq!(
        listed.access_list_count, 100,
        "a refused update changes nothing"
    );

    // 60 + 40 is at the cap and applies.
    let mixed = update(entries(100, 60), entries(0, 40))
        .await
        .expect("60 to add and 40 to remove are within the cap");
    assert_eq!(mixed.added.len(), 60);
    assert_eq!(mixed.removed.len(), 40);
    assert_eq!(mixed.access_list_count, 120);
}

#[tokio::test]
async fn audit_and_config_readers_deny_a_non_admin() {
    // The generic audit/list and config/show consumers (which replaced the
    // retired messaging/admin/* readers) are admin-only. A standard account must
    // be refused for both. (Role grants/strips are account/update, whose
    // non-admin denial is covered above; admin/list is the accountType filter on
    // account/list, whose non-admin denial is covered above too.)
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    assert!(
        env.atm
            .trust_tasks()
            .audit_list(&alice.profile, None, None)
            .await
            .is_err(),
        "non-admin audit/list must be refused"
    );
    assert!(
        env.atm
            .trust_tasks()
            .config_show(&alice.profile, None)
            .await
            .is_err(),
        "non-admin config/show must be refused"
    );
}

#[tokio::test]
async fn account_update_acl_self_service_changes_a_self_manageable_flag() {
    use affinidi_messaging_sdk::tasks::messaging::account::update::v0_2::MediatorAcl;

    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    // allow_all grants alice the self-change bits, so she may change her own
    // `anonReceive` (a self-manageable capability) from true to false.
    let acl: MediatorAcl = MediatorAcl::builder()
        .anon_receive(Some(false))
        .try_into()
        .expect("MediatorAcl has no required member");
    let updated = env
        .atm
        .trust_tasks()
        .account_update(&alice.profile, None, None, Some(acl), None)
        .await
        .expect("alice self-manages her own ACL");
    assert_eq!(updated.acl.anon_receive, Some(false));

    // Persisted across a fresh read.
    let got = env
        .atm
        .trust_tasks()
        .acl_get(&alice.profile, vec![alice.did_hash()])
        .await
        .expect("re-read alice's ACL");
    assert_eq!(got.entries[0].acl.anon_receive, Some(false));
}

#[tokio::test]
async fn account_update_acl_self_service_refuses_an_admin_only_flag() {
    use affinidi_messaging_sdk::tasks::messaging::account::update::v0_2::MediatorAcl;

    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    // `blocked` is admin-only — alice may not set it even on her own account.
    let acl: MediatorAcl = MediatorAcl::builder()
        .blocked(Some(true))
        .try_into()
        .expect("MediatorAcl has no required member");
    let denied = env
        .atm
        .trust_tasks()
        .account_update(&alice.profile, None, None, Some(acl), None)
        .await;
    assert!(
        denied.is_err(),
        "a non-admin may not change an admin-only flag"
    );
}

#[tokio::test]
async fn a_signed_task_is_accepted_when_the_mediator_enforces_proofs() {
    // With `trust_task_verification = enforce`, a proof-required task from the
    // SDK must still succeed: the SDK stamps `issuedAt` and signs with the
    // profile's Ed25519 key, and the mediator verifies that proof against the
    // profile's DID document. If either side drifted, this refuses with
    // `message.trust_task.proof_required` / `proof_invalid`.
    use affinidi_messaging_sdk::tasks::messaging::account::update::v0_2::QueueLimits;
    use affinidi_messaging_test_mediator::{TestMediator, TrustTaskVerification};

    let mediator = TestMediator::builder()
        .trust_task_verification(TrustTaskVerification::Enforce)
        .spawn()
        .await
        .expect("spawn enforcing mediator");
    let env = TestEnvironment::new(mediator)
        .await
        .expect("wire the SDK to the mediator");

    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    let updated = env
        .atm
        .trust_tasks()
        .account_update(
            &alice.profile,
            None,
            None,
            None,
            Some(
                QueueLimits::builder()
                    .send_queue_limit(Some(7))
                    .try_into()
                    .expect("QueueLimits has no required member"),
            ),
        )
        .await
        .expect("a signed, fresh account/update is accepted under enforce");
    assert_eq!(
        updated.queue_limits.and_then(|q| q.send_queue_limit),
        Some(7)
    );
}

#[tokio::test]
async fn a_trust_task_response_is_signed_by_the_mediator() {
    // Send a Trust Task by hand so the raw response body is visible, then
    // verify its proof over the JSON exactly as received, against the
    // mediator's own DID document.
    use affinidi_data_integrity::VerifyOptions;
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use affinidi_messaging_didcomm::message::Message;
    use affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE;
    use affinidi_messaging_sdk::transports::SendMessageResponse;
    use std::sync::Arc;
    use trust_tasks_proof::affinidi::{
        CachedDidResolver, ProofPurpose, PurposeBound, parse_data_integrity_proof,
    };

    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");
    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");
    let mediator_did = env.mediator.did().to_string();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let task = serde_json::json!({
        "id": "urn:uuid:7c1e0a1e-0000-4000-8000-000000000042",
        "type": "https://trusttasks.org/spec/messaging/ping/0.1",
        "issuer": alice.did,
        "recipient": mediator_did,
        "payload": { "nonce": "signed-response" },
    });
    let msg = Message::build(
        "urn:uuid:7c1e0a1e-0000-4000-8000-0000000000ff".to_string(),
        ENVELOPE_TYPE.to_string(),
        task,
    )
    .to(mediator_did.clone())
    .from(alice.did.clone())
    .created_time(now)
    .expires_time(now + 60)
    .finalize();
    let msg_id = msg.id.clone();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, &mediator_did, Some(&alice.did), None)
        .await
        .expect("authcrypt the ping");

    let SendMessageResponse::Message(reply) = env
        .atm
        .send_message(&alice.profile, &packed, &msg_id, true, true)
        .await
        .expect("mediator answers the ping")
    else {
        panic!("expected a response message");
    };
    let body = reply.body;

    assert_eq!(body["issuer"].as_str(), Some(mediator_did.as_str()));
    let proof = parse_data_integrity_proof(body.get("proof").expect("the response is signed"))
        .expect("a Data Integrity proof");
    assert_eq!(
        proof.verification_method.split('#').next(),
        Some(mediator_did.as_str()),
        "signed with the mediator's own key"
    );

    let mut unsigned = body.as_object().unwrap().clone();
    unsigned.remove("proof");
    // Bound to the purpose the proof declares, so the mediator's key must be
    // listed under that relationship in its DID document.
    let resolver = PurposeBound::new(
        CachedDidResolver::new(Arc::new(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .unwrap(),
        )),
        ProofPurpose::parse(&proof.proof_purpose).expect("a known proofPurpose"),
    );
    proof
        .verify(
            &serde_json::Value::Object(unsigned),
            &resolver,
            VerifyOptions::new(),
        )
        .await
        .expect("the response proof verifies against the mediator DID");
}

#[tokio::test]
async fn request_response_survives_a_concurrent_live_stream_reader() {
    // A console reads its live stream (monitor events, pushed messages) while it
    // makes request/response Trust Task calls on the same connection. The reply
    // to a call must reach that call, not the reader: `send_message` registers
    // interest in the reply before transmitting, and the websocket task offers
    // an inbound message to a registered reply before any pending `next`.
    // Registering after transmitting let a fast reply fall to the reader, and
    // the call timed out ten seconds later.
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");
    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = {
        let atm = env.atm.clone();
        let profile = alice.profile.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut stolen = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                // Unsolicited traffic (e.g. the pickup `status` sent when live
                // delivery is enabled) is the reader's to take; a Trust Task
                // reply is not.
                if let Ok(Some((m, _))) = atm
                    .message_pickup()
                    .live_stream_next(&profile, Some(std::time::Duration::from_millis(100)), false)
                    .await
                    && m.typ == affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE
                {
                    stolen.push(format!("{} thid={:?}", m.typ, m.thid));
                }
            }
            stolen
        })
    };

    for i in 0..20 {
        let started = std::time::Instant::now();
        env.atm
            .trust_tasks()
            .account_get(&alice.profile, None)
            .await
            .unwrap_or_else(|e| panic!("call {i} lost its reply to the live-stream reader: {e:?}"));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "call {i} only completed after a timeout"
        );
    }

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let stolen = reader.await.expect("reader task");
    assert!(
        stolen.is_empty(),
        "no reply was handed to the reader: {stolen:?}"
    );
}

/// Send one Trust Task document by hand, as alice, and return the reply body.
/// Used to speak a version the SDK does not send yet.
async fn send_raw_task(
    env: &TestEnvironment,
    alice: &affinidi_messaging_test_mediator::TestUser,
    type_uri: &str,
    payload: serde_json::Value,
) -> serde_json::Value {
    use affinidi_messaging_didcomm::message::Message;
    use affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE;
    use affinidi_messaging_sdk::transports::SendMessageResponse;

    let mediator_did = env.mediator.did().to_string();
    let now = affinidi_time::now();
    let task = serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": alice.did,
        "recipient": mediator_did,
        "issuedAt": affinidi_time::format_rfc3339_secs(now).unwrap(),
        "payload": payload,
    });
    let secs = affinidi_time::unix_seconds(now) as u64;
    let msg = Message::build(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        ENVELOPE_TYPE.to_string(),
        task,
    )
    .to(mediator_did.clone())
    .from(alice.did.clone())
    .created_time(secs)
    .expires_time(secs + 60)
    .finalize();
    let msg_id = msg.id.clone();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, &mediator_did, Some(&alice.did), None)
        .await
        .expect("authcrypt the task");
    let SendMessageResponse::Message(reply) = env
        .atm
        .send_message(&alice.profile, &packed, &msg_id, true, true)
        .await
        .expect("the mediator answers")
    else {
        panic!("expected a response message");
    };
    reply.body
}

#[tokio::test]
async fn ping_is_served_at_0_2_beside_0_1() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");
    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    const V0_2: &str = "https://trusttasks.org/spec/messaging/ping/0.2";
    let body = send_raw_task(&env, &alice, V0_2, serde_json::json!({"nonce": "n-0.2"})).await;
    assert_eq!(body["type"], format!("{V0_2}#response"), "{body}");
    assert_eq!(body["payload"]["nonce"], "n-0.2");
    assert!(body["payload"]["respondedAt"].is_string(), "{body}");
    assert!(body["payload"].get("serverTime").is_none(), "{body}");
    assert!(body.get("proof").is_some(), "a 0.2 response is signed too");

    // A 0.1 client is still answered in 0.1.
    const V0_1: &str = "https://trusttasks.org/spec/messaging/ping/0.1";
    let body = send_raw_task(&env, &alice, V0_1, serde_json::json!({"nonce": "n-0.1"})).await;
    assert_eq!(body["type"], format!("{V0_1}#response"), "{body}");
    assert!(body["payload"]["serverTime"].is_string(), "{body}");
    assert!(body["payload"].get("respondedAt").is_none(), "{body}");
}

#[tokio::test]
async fn account_get_is_served_at_0_2() {
    let env = TestEnvironment::spawn()
        .await
        .expect("spawn test environment");
    let alice = env.add_user("alice").await.expect("add alice");
    env.atm
        .profile_add(&alice.profile, true)
        .await
        .expect("enable websocket for alice");

    const V0_2: &str = "https://trusttasks.org/spec/messaging/account/get/0.2";
    let body = send_raw_task(
        &env,
        &alice,
        V0_2,
        serde_json::json!({"did": alice.did_hash()}),
    )
    .await;
    assert_eq!(body["type"], format!("{V0_2}#response"), "{body}");
    let account = &body["payload"]["account"];
    assert_eq!(account["did"], alice.did_hash().as_str());
    for key in ["lastReceivedAt", "lastAuthenticatedAt"] {
        let v = &account[key];
        assert!(
            v.is_null() || v.is_string(),
            "{key} is an RFC 3339 string at 0.2: {v}"
        );
    }
}
