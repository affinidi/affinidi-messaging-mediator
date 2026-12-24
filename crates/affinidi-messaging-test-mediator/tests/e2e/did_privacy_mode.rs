//! `security.did_privacy_mode`: a strict mediator carries DID hashes in the
//! VID members of its account and access-list Trust Tasks, a permissive one
//! carries the DIDs, and discovery says which per task (`vidForm`). Changing
//! the mode of a store that has accounts is refused unless confirmed, and a
//! confirmed change removes every account but the mediator's and the root
//! admin's.

use crate::common::init_tracing;

use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator::store::MemoryStore;
use affinidi_messaging_mediator_common::did_identity::did_hash;
use affinidi_messaging_mediator_common::store::prelude::*;
use affinidi_messaging_mediator_common::types::accounts::AccountType;
use affinidi_messaging_mediator_common::types::acls::MediatorACLSet;
use affinidi_messaging_sdk::protocols::trust_tasks::{
    ENVELOPE_TYPE, ERROR_FORMAT_DOCUMENT, ERROR_FORMAT_MEMBER,
};
use affinidi_messaging_sdk::transports::SendMessageResponse;
use affinidi_messaging_test_mediator::{
    DidPrivacyMode, DidPrivacyModeChange, TestEnvironment, TestMediator, TestUser,
};
use affinidi_secrets_resolver::secrets::KeyType;
use serde_json::{Value, json};
use std::sync::Arc;
use trust_tasks_proof::affinidi::{SignOptions, sign_trust_task};
use uuid::Uuid;

const ACCOUNT_GET: &str = "https://trusttasks.org/spec/messaging/account/get/0.1";
const ACCOUNT_GET_V0_2: &str = "https://trusttasks.org/spec/messaging/account/get/0.2";
const ACCOUNT_GET_V0_3: &str = "https://trusttasks.org/spec/messaging/account/get/0.3";
const ACCOUNT_UPDATE_V0_3: &str = "https://trusttasks.org/spec/messaging/account/update/0.3";
const ACCOUNT_LIST_V0_3: &str = "https://trusttasks.org/spec/messaging/account/list/0.3";
const MONITOR_SUBSCRIBE_V0_3: &str = "https://trusttasks.org/spec/messaging/monitor/subscribe/0.3";
const ACCOUNT_REMOVE: &str = "https://trusttasks.org/spec/messaging/account/remove/0.1";
const ACCOUNT_LIST: &str = "https://trusttasks.org/spec/messaging/account/list/0.1";
const ACCESS_LIST_UPDATE: &str = "https://trusttasks.org/spec/messaging/access-list/update/0.1";
const ACCESS_LIST_LIST: &str = "https://trusttasks.org/spec/messaging/access-list/list/0.1";
const MESSAGE_LIST: &str = "https://trusttasks.org/spec/messaging/message/list/0.1";
const PING: &str = "https://trusttasks.org/spec/messaging/ping/0.1";
const DISCOVERY: &str = "https://trusttasks.org/spec/trust-task-discovery/0.5";
const DISCOVERY_V0_4: &str = "https://trusttasks.org/spec/trust-task-discovery/0.4";
const ERROR_TYPE: &str = "https://trusttasks.org/spec/trust-task-error/0.6";

const BOB: &str = "did:example:bob";

async fn env(mode: DidPrivacyMode) -> TestEnvironment {
    let mediator = TestMediator::builder()
        .did_privacy_mode(mode)
        .spawn()
        .await
        .expect("spawn mediator");
    TestEnvironment::new(mediator).await.expect("env")
}

async fn online(env: &TestEnvironment, alias: &str, role: Option<AccountType>) -> TestUser {
    let user = env.add_user(alias).await.expect("add user");
    if let Some(role) = role {
        env.mediator
            .store()
            .account_set_role(&user.did_hash(), &role)
            .await
            .expect("set role");
    }
    env.atm
        .profile_add(&user.profile, true)
        .await
        .expect("websocket");
    user
}

/// Send a task signed by `from`, asking for `trust-task-error` documents,
/// and return the reply body.
async fn task(env: &TestEnvironment, from: &TestUser, type_uri: &str, payload: Value) -> Value {
    let mediator_did = env.mediator.did().to_string();
    let now = affinidi_time::now();
    let mut doc = json!({
        "id": format!("urn:uuid:{}", Uuid::new_v4()),
        "type": type_uri,
        "issuer": from.did,
        "recipient": mediator_did,
        "issuedAt": affinidi_time::format_rfc3339_secs(now).unwrap(),
        "payload": payload,
    });
    doc[ERROR_FORMAT_MEMBER] = json!(ERROR_FORMAT_DOCUMENT);
    let key = from
        .secrets
        .iter()
        .find(|s| s.get_key_type() == KeyType::Ed25519)
        .expect("an Ed25519 signing key");
    let doc = sign_trust_task(&doc, key, SignOptions::new())
        .await
        .expect("sign the task");
    let secs = affinidi_time::unix_seconds(now) as u64;
    let msg = Message::build(
        format!("urn:uuid:{}", Uuid::new_v4()),
        ENVELOPE_TYPE.to_string(),
        doc,
    )
    .to(mediator_did.clone())
    .from(from.did.clone())
    .created_time(secs)
    .expires_time(secs + 60)
    .finalize();
    let msg_id = msg.id.clone();
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, &mediator_did, Some(&from.did), None)
        .await
        .expect("authcrypt");
    match env
        .atm
        .send_message(&from.profile, &packed, &msg_id, true, true)
        .await
    {
        Ok(SendMessageResponse::Message(reply)) => reply.body,
        other => panic!("expected a reply, got {other:?}"),
    }
}

/// The `vidForm` discovery states for `type_uri`, or `None` for an entry in
/// shorthand form. Panics if the type is not listed.
fn vid_form<'a>(discovered: &'a Value, type_uri: &str) -> Option<&'a str> {
    let entries = discovered["payload"]["supportedTypes"]
        .as_array()
        .unwrap_or_else(|| panic!("no supportedTypes: {discovered:#}"));
    for entry in entries {
        if entry.as_str() == Some(type_uri) {
            return None;
        }
        if entry["type"] == type_uri {
            return entry["vidForm"].as_str();
        }
    }
    panic!("{type_uri} is not listed: {discovered:#}");
}

/// The `acceptanceWindow` discovery states for `type_uri`, if any.
fn acceptance_window<'a>(discovered: &'a Value, type_uri: &str) -> Option<&'a Value> {
    discovered["payload"]["supportedTypes"]
        .as_array()?
        .iter()
        .find(|entry| entry["type"] == type_uri)?
        .get("acceptanceWindow")
}

fn refused_as_malformed(body: &Value) {
    assert_eq!(body["type"], ERROR_TYPE, "{body:#}");
    assert_eq!(body["payload"]["code"], "malformedRequest", "{body:#}");
}

#[tokio::test]
async fn a_strict_mediator_carries_hashes_and_says_so() {
    init_tracing();
    let env = env(DidPrivacyMode::Strict).await;
    let alice = online(&env, "alice", None).await;

    let found = task(&env, &alice, DISCOVERY, json!({})).await;
    assert_eq!(found["type"], format!("{DISCOVERY}#response"), "{found:#}");
    assert_eq!(vid_form(&found, ACCOUNT_GET), Some("sha256"));
    assert_eq!(vid_form(&found, ACCOUNT_GET_V0_2), Some("sha256"));
    assert_eq!(vid_form(&found, ACCESS_LIST_UPDATE), Some("sha256"));
    assert_eq!(vid_form(&found, MESSAGE_LIST), Some("sha256"));
    assert_eq!(vid_form(&found, PING), None);
    assert_eq!(vid_form(&found, DISCOVERY), None);
    // VTI-TRN-047: the window a consequential task is held to is stated.
    let window = acceptance_window(&found, ACCOUNT_UPDATE_V0_3).expect("a window");
    assert_eq!(window["maxAgeSeconds"], 300, "{found:#}");
    assert_eq!(window["clockSkewSeconds"], 60, "{found:#}");
    assert!(acceptance_window(&found, PING).is_none(), "{found:#}");

    let got = task(
        &env,
        &alice,
        ACCOUNT_GET,
        json!({ "did": alice.did_hash() }),
    )
    .await;
    assert_eq!(
        got["payload"]["account"]["did"],
        alice.did_hash(),
        "{got:#}"
    );

    let refused = task(&env, &alice, ACCOUNT_GET, json!({ "did": alice.did })).await;
    refused_as_malformed(&refused);

    // messaging/account 0.3 follows the mode too, and keeps its requirePq.
    assert_eq!(vid_form(&found, ACCOUNT_GET_V0_3), Some("sha256"));
    assert_eq!(vid_form(&found, ACCOUNT_UPDATE_V0_3), Some("sha256"));
    assert_eq!(vid_form(&found, MONITOR_SUBSCRIBE_V0_3), Some("sha256"));
    let updated = task(
        &env,
        &alice,
        ACCOUNT_UPDATE_V0_3,
        json!({ "did": alice.did_hash(), "requirePq": true }),
    )
    .await;
    assert_eq!(
        updated["payload"]["account"]["did"],
        alice.did_hash(),
        "{updated:#}"
    );
    assert_eq!(
        updated["payload"]["account"]["requirePq"], true,
        "{updated:#}"
    );
    let refused = task(&env, &alice, ACCOUNT_GET_V0_3, json!({ "did": alice.did })).await;
    refused_as_malformed(&refused);

    // Nothing holds a DID.
    let records = env
        .mediator
        .store()
        .did_records_get(&[alice.did_hash()])
        .await
        .expect("read");
    assert!(records.is_empty(), "{records:?}");
}

#[tokio::test]
async fn a_permissive_mediator_carries_dids_and_says_so() {
    init_tracing();
    let env = env(DidPrivacyMode::Permissive).await;
    let alice = online(&env, "alice", None).await;
    let admin = online(&env, "operator", Some(AccountType::Admin)).await;

    let found = task(&env, &alice, DISCOVERY, json!({})).await;
    assert_eq!(vid_form(&found, ACCOUNT_GET), Some("vid"));
    assert_eq!(vid_form(&found, ACCOUNT_GET_V0_2), Some("vid"));
    assert_eq!(vid_form(&found, ACCOUNT_LIST), Some("vid"));
    assert_eq!(vid_form(&found, ACCESS_LIST_UPDATE), Some("vid"));
    // Message tasks name peers whose DIDs the mediator never holds.
    assert_eq!(vid_form(&found, MESSAGE_LIST), Some("sha256"));
    // 0.4 is still answered, without vidForm.
    let old = task(&env, &alice, DISCOVERY_V0_4, json!({})).await;
    assert_eq!(old["type"], format!("{DISCOVERY_V0_4}#response"), "{old:#}");

    // The DID in, the DID out; its login recorded it.
    let got = task(&env, &alice, ACCOUNT_GET, json!({ "did": alice.did })).await;
    assert_eq!(got["payload"]["account"]["did"], alice.did, "{got:#}");
    let got = task(&env, &alice, ACCOUNT_GET_V0_2, json!({ "did": alice.did })).await;
    assert_eq!(got["payload"]["account"]["did"], alice.did, "{got:#}");

    // messaging/account 0.3: the DID in and out, and each account's stored
    // requirePq still reported (it is looked up by hash before the DIDs go
    // back in).
    assert_eq!(vid_form(&found, ACCOUNT_GET_V0_3), Some("vid"));
    assert_eq!(vid_form(&found, ACCOUNT_LIST_V0_3), Some("vid"));
    assert_eq!(vid_form(&found, MONITOR_SUBSCRIBE_V0_3), Some("sha256"));
    let updated = task(
        &env,
        &alice,
        ACCOUNT_UPDATE_V0_3,
        json!({ "did": alice.did, "requirePq": true }),
    )
    .await;
    assert_eq!(
        updated["payload"]["account"]["did"], alice.did,
        "{updated:#}"
    );
    assert_eq!(
        updated["payload"]["account"]["requirePq"], true,
        "{updated:#}"
    );
    let got = task(&env, &alice, ACCOUNT_GET_V0_3, json!({ "did": alice.did })).await;
    assert_eq!(got["payload"]["account"]["did"], alice.did, "{got:#}");
    assert_eq!(got["payload"]["account"]["requirePq"], true, "{got:#}");
    let refused = task(
        &env,
        &alice,
        ACCOUNT_UPDATE_V0_3,
        json!({ "did": alice.did_hash(), "requirePq": false }),
    )
    .await;
    refused_as_malformed(&refused);
    let accounts = task(&env, &admin, ACCOUNT_LIST_V0_3, json!({})).await;
    let alice_row = accounts["payload"]["accounts"]
        .as_array()
        .unwrap_or_else(|| panic!("no accounts: {accounts:#}"))
        .iter()
        .find(|a| a["did"] == alice.did)
        .unwrap_or_else(|| panic!("alice not listed by her DID: {accounts:#}"));
    assert_eq!(alice_row["requirePq"], true, "{accounts:#}");

    // A hash is refused.
    let refused = task(
        &env,
        &alice,
        ACCOUNT_GET,
        json!({ "did": alice.did_hash() }),
    )
    .await;
    refused_as_malformed(&refused);

    // An access-list entry named by its DID is answered and listed by it.
    let updated = task(
        &env,
        &alice,
        ACCESS_LIST_UPDATE,
        json!({ "did": alice.did, "add": [BOB] }),
    )
    .await;
    assert_eq!(updated["payload"]["did"], alice.did, "{updated:#}");
    assert_eq!(updated["payload"]["added"], json!([BOB]), "{updated:#}");
    let listed = task(&env, &alice, ACCESS_LIST_LIST, json!({ "did": alice.did })).await;
    assert_eq!(listed["payload"]["entries"], json!([BOB]), "{listed:#}");

    // An entry that is also an account keeps its DID when the account goes.
    let carol = online(&env, "carol", None).await;
    task(
        &env,
        &alice,
        ACCESS_LIST_UPDATE,
        json!({ "did": alice.did, "add": [carol.did] }),
    )
    .await;
    let removed = task(&env, &admin, ACCOUNT_REMOVE, json!({ "did": carol.did })).await;
    assert_eq!(removed["payload"]["did"], carol.did, "{removed:#}");
    let listed = task(&env, &alice, ACCESS_LIST_LIST, json!({ "did": alice.did })).await;
    let mut entries: Vec<&str> = listed["payload"]["entries"]
        .as_array()
        .unwrap_or_else(|| panic!("no entries: {listed:#}"))
        .iter()
        .filter_map(Value::as_str)
        .collect();
    entries.sort_unstable();
    let mut expected = vec![BOB, carol.did.as_str()];
    expected.sort_unstable();
    assert_eq!(entries, expected, "{listed:#}");
    let dropped = task(
        &env,
        &alice,
        ACCESS_LIST_UPDATE,
        json!({ "did": alice.did, "remove": [carol.did] }),
    )
    .await;
    assert_eq!(
        dropped["payload"]["removed"],
        json!([carol.did]),
        "{dropped:#}"
    );

    // Every account is listed by its DID, the root admin and the mediator
    // included: their DIDs come from the configuration.
    let accounts = task(&env, &admin, ACCOUNT_LIST, json!({})).await;
    let dids: Vec<&str> = accounts["payload"]["accounts"]
        .as_array()
        .unwrap_or_else(|| panic!("no accounts: {accounts:#}"))
        .iter()
        .filter_map(|a| a["did"].as_str())
        .collect();
    for did in [
        alice.did.as_str(),
        admin.did.as_str(),
        env.mediator.admin_did(),
        env.mediator.did(),
    ] {
        assert!(dids.contains(&did), "{did} missing from {dids:?}");
    }
    assert!(dids.iter().all(|d| d.starts_with("did:")), "{dids:?}");
}

/// A store with one ordinary account, kept by a strict mediator.
async fn strict_store_with_an_account() -> (Arc<MemoryStore>, String) {
    let store = Arc::new(MemoryStore::new());
    let first = TestMediator::builder()
        .store(store.clone())
        .spawn()
        .await
        .expect("spawn strict");
    let carol = did_hash("did:example:carol");
    store
        .account_add(&carol, &MediatorACLSet::default(), None)
        .await
        .expect("add carol");
    first.shutdown();
    (store, carol)
}

#[tokio::test]
async fn an_unconfirmed_mode_change_refuses_to_start_and_keeps_the_accounts() {
    init_tracing();
    let (store, carol) = strict_store_with_an_account().await;

    let refused = TestMediator::builder()
        .store(store.clone())
        .did_privacy_mode(DidPrivacyMode::Permissive)
        .spawn()
        .await;
    match refused {
        Err(e) => assert!(
            e.to_string().contains("did_privacy_mode_change"),
            "the refusal says how to confirm: {e}"
        ),
        Ok(_) => panic!("a mode change must not start unconfirmed"),
    }
    assert!(store.account_exists(&carol).await.expect("exists"));
    assert_eq!(
        store.did_privacy_mode_get().await.expect("mode").as_deref(),
        Some("strict")
    );

    // A confirmation for the other direction does not do.
    let refused = TestMediator::builder()
        .store(store.clone())
        .did_privacy_mode(DidPrivacyMode::Permissive)
        .did_privacy_mode_change(DidPrivacyModeChange {
            from: DidPrivacyMode::Permissive,
            to: DidPrivacyMode::Strict,
        })
        .spawn()
        .await;
    assert!(refused.is_err(), "the wrong confirmation is refused");
    assert!(store.account_exists(&carol).await.expect("exists"));
}

#[tokio::test]
async fn a_confirmed_mode_change_removes_the_accounts_but_the_privileged_two() {
    init_tracing();
    let (store, carol) = strict_store_with_an_account().await;
    let admin = TestMediator::random_admin_identity().expect("admin identity");

    let permissive = TestMediator::builder()
        .store(store.clone())
        .admin_identity(admin.clone())
        .did_privacy_mode(DidPrivacyMode::Permissive)
        .did_privacy_mode_change(DidPrivacyModeChange {
            from: DidPrivacyMode::Strict,
            to: DidPrivacyMode::Permissive,
        })
        .spawn()
        .await
        .expect("a confirmed change starts");
    assert!(!store.account_exists(&carol).await.expect("exists"));
    let root = store
        .account_get(&did_hash(&admin.did))
        .await
        .expect("get")
        .expect("the root admin is seeded again");
    assert_eq!(root._type, AccountType::RootAdmin);
    assert_eq!(
        store.did_privacy_mode_get().await.expect("mode").as_deref(),
        Some("permissive")
    );
    let records = store
        .did_records_get(&[did_hash(&admin.did)])
        .await
        .expect("records");
    assert_eq!(
        records.get(&did_hash(&admin.did)).map(String::as_str),
        Some(admin.did.as_str()),
        "the root admin's DID comes from the configuration"
    );
    permissive.shutdown();

    // The same mode again starts as it is, a confirmation left set or not.
    let again = TestMediator::builder()
        .store(store.clone())
        .admin_identity(admin.clone())
        .did_privacy_mode(DidPrivacyMode::Permissive)
        .spawn()
        .await
        .expect("an unchanged mode starts");
    again.shutdown();

    // Back to strict: the DID records go too.
    let strict = TestMediator::builder()
        .store(store.clone())
        .admin_identity(admin.clone())
        .did_privacy_mode_change(DidPrivacyModeChange {
            from: DidPrivacyMode::Permissive,
            to: DidPrivacyMode::Strict,
        })
        .spawn()
        .await
        .expect("a confirmed change back starts");
    assert!(
        store
            .did_records_get(&[did_hash(&admin.did)])
            .await
            .expect("records")
            .is_empty(),
        "a strict store holds no DID"
    );
    assert!(
        store
            .account_exists(&did_hash(&admin.did))
            .await
            .expect("exists"),
        "the root admin keeps its account"
    );
    strict.shutdown();
}

#[tokio::test]
async fn a_new_store_takes_the_configured_mode_without_a_confirmation() {
    init_tracing();
    let store = Arc::new(MemoryStore::new());
    let mediator = TestMediator::builder()
        .store(store.clone())
        .did_privacy_mode(DidPrivacyMode::Permissive)
        .spawn()
        .await
        .expect("a new store needs no confirmation");
    assert_eq!(
        store.did_privacy_mode_get().await.expect("mode").as_deref(),
        Some("permissive")
    );
    mediator.shutdown();
}
