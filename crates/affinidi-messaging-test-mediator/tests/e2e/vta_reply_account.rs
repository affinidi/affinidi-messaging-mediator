//! The account the VTA loopback refresh reads the VTA's reply from
//! (`affinidi_messaging_mediator::common::vta_reply_account`), through the real
//! delivery paths.
//!
//! The mediator creates it for its own VTA credential when the credential has
//! none (after a re-provision mints a new one). It must take the VTA's reply —
//! delivered directly or forwarded — under both `mediator_acl_mode` values and
//! whatever `global_acl_default` says, `DENY_ALL` included, and refuse every
//! other sender.

use crate::common;

use affinidi_messaging_didcomm::Message;
use affinidi_messaging_mediator::common::vta_reply_account::{
    ReplyAccount, ensure_vta_reply_account,
};
use affinidi_messaging_mediator_common::store::types::Session;
use affinidi_messaging_mediator_common::types::accounts::AccountType;
use affinidi_messaging_mediator_common::types::messages::Folder;
use affinidi_messaging_test_mediator::{
    AccessListModeType, MediatorACLSet, TestEnvironment, TestMediator, TestUser, acl,
};
use common::init_tracing;
use serde_json::json;
use uuid::Uuid;

async fn spawn(mode: AccessListModeType, default: MediatorACLSet) -> TestEnvironment {
    let mediator = TestMediator::builder()
        .local_direct_delivery(true, false)
        .enable_forwarding(true)
        .global_acl_default(default)
        .acl_mode(mode)
        .spawn()
        .await
        .expect("spawn mediator");
    TestEnvironment::new(mediator)
        .await
        .expect("wire SDK environment")
}

fn basic_message(sender: &TestUser, to: &str) -> Message {
    let now = common::now();
    Message::build(
        Uuid::new_v4().to_string(),
        "https://didcomm.org/basicmessage/2.0/message".to_string(),
        json!({ "content": "a reply" }),
    )
    .to(to.to_string())
    .from(sender.did.clone())
    .created_time(now)
    .expires_time(now + 60)
    .finalize()
}

/// Authcrypt a message from `sender` to `to` and hand it to the mediator
/// unwrapped: direct delivery.
async fn send_direct(env: &TestEnvironment, sender: &TestUser, to: &str) -> Result<(), String> {
    let msg = basic_message(sender, to);
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, to, Some(&sender.did), Some(&sender.did))
        .await
        .map_err(|e| format!("pack: {e}"))?;
    env.atm
        .send_message(&sender.profile, &packed, &msg.id, false, false)
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

/// The same message wrapped in a forward to this mediator naming `to` as the
/// next hop.
async fn send_forward(env: &TestEnvironment, sender: &TestUser, to: &str) -> Result<(), String> {
    let msg = basic_message(sender, to);
    let (packed, _) = env
        .atm
        .pack_encrypted(&msg, to, Some(&sender.did), Some(&sender.did))
        .await
        .map_err(|e| format!("pack: {e}"))?;
    let (_id, forward) = env
        .atm
        .routing()
        .forward_message(
            &sender.profile,
            false,
            &packed,
            env.mediator.did(),
            to,
            None,
            None,
        )
        .await
        .map_err(|e| format!("wrap forward: {e}"))?;
    env.atm
        .send_message(&sender.profile, &forward, &msg.id, false, false)
        .await
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

async fn queued(env: &TestEnvironment, did_hash: &str) -> usize {
    env.mediator
        .store()
        .list_messages(did_hash, Folder::Inbox, None, 100)
        .await
        .expect("list the credential's queue")
        .len()
}

#[tokio::test]
async fn the_reply_account_takes_the_vtas_reply_and_nobody_elses_in_every_acl_mode() {
    init_tracing();

    for mode in [
        AccessListModeType::ExplicitAllow,
        AccessListModeType::ExplicitDeny,
    ] {
        for (default_name, default) in [
            ("ALLOW_ALL", acl::allow_all()),
            ("DENY_ALL", acl::deny_all()),
        ] {
            let case = format!("{mode:?} / {default_name}");
            let env = spawn(mode.clone(), default).await;
            let vta = env.add_user("VTA").await.expect("add the VTA");
            let stranger = env.add_user("Stranger").await.expect("add a stranger");
            // The mediator's new VTA credential: its DID document names this
            // mediator, and it has never connected, so it has no account.
            let credential = env
                .add_user("Credential")
                .await
                .expect("mint the credential");
            let admin = Session {
                account_type: AccountType::RootAdmin,
                ..Default::default()
            };
            let store = env.mediator.store();
            store
                .account_remove(&admin, &credential.did_hash())
                .await
                .expect("remove the credential's account");

            // Without the account the VTA's reply has nowhere to go: the
            // state the refresh was stranded in.
            let refused = send_direct(&env, &vta, &credential.did)
                .await
                .expect_err("no account, no delivery");
            assert!(refused.contains("delivery.refused"), "{case}: {refused}");

            assert_eq!(
                ensure_vta_reply_account(store.as_ref(), &credential.did, &vta.did, 100)
                    .await
                    .expect("ensure the reply account"),
                ReplyAccount::Created,
                "{case}"
            );

            send_direct(&env, &vta, &credential.did)
                .await
                .unwrap_or_else(|e| panic!("{case}: the VTA's direct reply is taken: {e}"));
            send_forward(&env, &vta, &credential.did)
                .await
                .unwrap_or_else(|e| panic!("{case}: the VTA's forwarded reply is taken: {e}"));

            let refused = send_direct(&env, &stranger, &credential.did)
                .await
                .expect_err("a stranger's direct message is refused");
            assert!(refused.contains("delivery.refused"), "{case}: {refused}");
            let refused = send_forward(&env, &stranger, &credential.did)
                .await
                .expect_err("a stranger's forward is refused");
            assert!(refused.contains("delivery.refused"), "{case}: {refused}");

            assert_eq!(
                queued(&env, &credential.did_hash()).await,
                2,
                "{case}: exactly the VTA's two replies are queued"
            );
            // Nothing was widened for anyone else.
            assert_eq!(
                store
                    .get_did_acl(&stranger.did_hash())
                    .await
                    .unwrap()
                    .map(|a| a.to_u64()),
                Some(acl::allow_all().to_u64()),
                "{case}"
            );

            env.shutdown().await.expect("shutdown");
        }
    }
}
