//! A client that is replacing its signing key lists the old key first and the
//! new one after it. The mediator accepts what the new one signs, at the TSP
//! sign-in and in a message sealed to the mediator, and refuses a key that the
//! client does not list.
#![cfg(feature = "tsp")]

use affinidi_messaging_sdk::messages::fetch::FetchOptions;
use affinidi_messaging_test_mediator::{TestEnvironment, TestUser};
use affinidi_secrets_resolver::{SecretsResolver, secrets::Secret};

/// A user whose DID lists two signing keys and who holds only the second, so
/// the SDK signs with that one.
async fn on_the_second_key(env: &TestEnvironment, alias: &str) -> TestUser {
    let user = env.add_multi_key_user(alias, 2).await.expect("add user");
    let first = format!("{}#key-1", user.did);
    let secrets = env.tdk.secrets_resolver();
    assert!(secrets.get_secret(&first).await.is_some(), "was held");
    secrets.remove_secret(&first).await;
    assert!(secrets.get_secret(&first).await.is_none(), "is gone");
    user
}

/// A user who signs with a key that the DID does not list.
async fn on_an_unlisted_key(env: &TestEnvironment, alias: &str) -> TestUser {
    let user = on_the_second_key(env, alias).await;
    let first = format!("{}#key-1", user.did);
    env.tdk
        .secrets_resolver()
        .insert(Secret::generate_ed25519(Some(&first), None))
        .await;
    user
}

#[tokio::test]
async fn a_tsp_login_signed_with_the_second_listed_key_is_accepted() {
    let env = TestEnvironment::spawn_with_tsp_auth().await.expect("spawn");

    let alice = on_the_second_key(&env, "alice").await;
    env.atm
        .fetch_messages(&alice.profile, &FetchOptions::default())
        .await
        .expect("the sign-in with the second key is accepted");

    let mallory = on_an_unlisted_key(&env, "mallory").await;
    env.atm
        .fetch_messages(&mallory.profile, &FetchOptions::default())
        .await
        .expect_err("the sign-in with an unlisted key is refused");

    env.shutdown().await.expect("shut down");
}

#[tokio::test]
async fn a_routed_message_signed_with_the_second_listed_key_is_relayed() {
    // Signs in over DIDComm, so only the message depends on the signing key.
    let env = TestEnvironment::spawn_with_direct_delivery()
        .await
        .expect("spawn");
    let bob = env.add_user("bob").await.expect("add bob");
    let route = vec![env.mediator.did().to_string(), bob.did.clone()];

    let alice = on_the_second_key(&env, "alice").await;
    env.atm
        .tsp()
        .send_routed(&alice.profile, &route, b"hello")
        .await
        .expect("the layer signed with the second key is opened");

    let mallory = on_an_unlisted_key(&env, "mallory").await;
    let refused = env
        .atm
        .tsp()
        .send_routed(&mallory.profile, &route, b"hello")
        .await
        .expect_err("a layer signed with an unlisted key is refused");
    assert!(refused.to_string().contains("signature"), "{refused}");

    let fetched = env
        .atm
        .fetch_messages(&bob.profile, &FetchOptions::default())
        .await
        .expect("bob fetches messages");
    assert_eq!(fetched.success.len(), 1, "only alice's message arrived");

    env.shutdown().await.expect("shut down");
}
