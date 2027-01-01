//! Messages keep moving while the look-up of a DID document is slow, on one
//! websocket and on a mux connection, and nothing that was checked before a
//! wait is taken as given after it.
//!
//! The rules themselves are tested in the mediator's `lookups` module. Here
//! the mediator resolves `did:web` DIDs through [`Hosts`], which answer when
//! the test says so.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use affinidi_crypto::jose::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
use affinidi_did_common::{DID, document::DocumentExt};
use affinidi_did_resolver_cache_sdk::{Resolution, ResolverError};
use affinidi_messaging_didcomm::{Attachment, Message, jwe::encrypt};
use affinidi_messaging_mediator_common::{
    did_identity::did_hash,
    store::{
        MediatorStoreExt,
        mux::{self, MuxGrant, MuxLimits},
    },
};
use affinidi_messaging_sdk::messages::fetch::FetchOptions;
#[cfg(feature = "tsp")]
use affinidi_messaging_sdk::protocols::tsp::RelationshipState;
use affinidi_messaging_test_mediator::{
    AsyncResolver, DIDCacheClient, DIDCacheError, DidDocument, MethodName, RelayMode,
    TestEnvironment, TestMediator, TestMediatorBuilder, TestUser, acl,
};
use affinidi_secrets_resolver::secrets::Secret;
use affinidi_tdk::dids::{DID as PeerDid, KeyType, PeerKeyRole};
use futures_util::{SinkExt, StreamExt, future::BoxFuture};
use serde_json::{Value, json};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{self, ClientRequestBuilder},
};
use trust_tasks_proof::affinidi::{SignOptions, sign_trust_task};
use uuid::Uuid;

use crate::common::{init_tracing, now, poll_until, token_and_ws_uri};
use crate::forge::b64;

const REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

/// What the hosts of `did:web` DIDs answer, and when.
#[derive(Clone, Default)]
struct Hosts(Arc<Mutex<HashMap<String, Answer>>>);

#[derive(Clone)]
struct Answer {
    /// Closed once the host answers.
    silent: Arc<Semaphore>,
    document: Option<DidDocument>,
    /// How long it takes once it is no longer silent.
    takes: Duration,
}

impl Hosts {
    /// A DID whose host stays silent until [`answer`](Self::answer). It then
    /// has `document`, or none.
    fn silent(&self, name: &str, document: Option<DidDocument>) -> String {
        let id = Uuid::new_v4().simple();
        let did = format!("did:web:{name}.{id}.example");
        self.put(&did, document);
        did
    }

    fn put(&self, did: &str, document: Option<DidDocument>) {
        let answer = Answer {
            silent: Arc::new(Semaphore::new(0)),
            document,
            takes: Duration::ZERO,
        };
        self.0.lock().unwrap().insert(did.into(), answer);
    }

    fn answer(&self, did: &str) {
        self.0.lock().unwrap()[did].silent.close();
    }

    /// Have the host of `did` take `time` for each answer.
    fn answer_in(&self, did: &str, time: Duration) {
        self.0.lock().unwrap().get_mut(did).unwrap().takes = time;
        self.answer(did);
    }
}

impl AsyncResolver for Hosts {
    fn name(&self) -> &str {
        "TestHosts"
    }

    fn resolve<'a>(
        &'a self,
        did: &'a DID,
    ) -> Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        let answer = self.0.lock().unwrap().get(&did.to_string()).cloned();
        Box::pin(async move {
            let answer = answer?;
            let _ = answer.silent.acquire().await;
            tokio::time::sleep(answer.takes).await;
            let missing = || ResolverError::ResolutionFailed("no such document".into());
            Some(answer.document.ok_or_else(missing))
        })
    }
}

async fn environment(
    hosts: &Hosts,
    configure: impl FnOnce(TestMediatorBuilder) -> TestMediatorBuilder,
) -> TestEnvironment {
    init_tracing();
    let hosts = hosts.clone();
    let builder = TestMediator::builder()
        .enable_forwarding(true)
        .enable_external_forwarding(true)
        .local_direct_delivery(true, false)
        .global_acl_default(acl::allow_all())
        .did_resolver_hook(
            move |client: &mut DIDCacheClient| -> Result<(), DIDCacheError> {
                client.prepend_resolver(MethodName::Web, Box::new(hosts.clone()))
            },
        );
    let mediator = configure(builder).spawn().await.expect("mediator");
    TestEnvironment::new(mediator).await.expect("environment")
}

/// A `did:web` user, whose host is silent until told otherwise.
struct WebUser {
    did: String,
    secrets: Vec<Secret>,
}

impl WebUser {
    async fn new(env: &TestEnvironment, hosts: &Hosts, name: &str) -> Self {
        let (peer, secrets) = PeerDid::generate_did_peer(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            None,
        )
        .expect("keys");
        let document = env.tdk.did_resolver().resolve(&peer).await.unwrap().doc;
        let did = hosts.silent(name, None);
        let renamed = serde_json::to_string(&document)
            .unwrap()
            .replace(&peer, &did);
        hosts.put(&did, Some(serde_json::from_str(&renamed).unwrap()));
        let secrets = secrets
            .into_iter()
            .map(|mut secret| {
                secret.id = secret.id.replace(&peer, &did);
                secret
            })
            .collect();
        Self { did, secrets }
    }

    fn secret(&self, key: &str) -> &Secret {
        let found = self.secrets.iter().find(|s| s.id.ends_with(key));
        found.expect("the key")
    }

    async fn sign(&self, statement: Value) -> Value {
        sign_trust_task(&statement, self.secret("#key-1"), SignOptions::new())
            .await
            .expect("sign")
    }

    async fn add_account(&self, env: &TestEnvironment) {
        let (store, hash) = (env.mediator.store(), did_hash(&self.did));
        store
            .account_add(&hash, &acl::allow_all(), None)
            .await
            .expect("account");
    }

    /// Store this member's grant for `principal`, as if made while its
    /// document could be looked up.
    async fn grant(&self, env: &TestEnvironment, principal: &TestUser, scope: &[&str]) {
        self.add_account(env).await;
        let key = self.secret("#key-1");
        let grant: MuxGrant = serde_json::from_value(json!({
            "grantId": Uuid::new_v4().to_string(),
            "did": self.did,
            "didHash": did_hash(&self.did),
            "principal": principal.did,
            "principalHash": principal.did_hash(),
            "kid": key.id,
            "keyFp": sha256::digest(key.get_public_bytes()),
            "epoch": 0,
            "scope": scope,
            "iat": now(),
            "exp": now() + 3600,
            "state": "active",
            "statement": {},
        }))
        .expect("grant");
        let limits = MuxLimits::default();
        let principal = principal.did_hash();
        mux::modify(
            &*env.mediator.store(),
            &did_hash(&self.did),
            &limits,
            now(),
            Some(&principal),
            |record, count| mux::put_grant(record, grant.clone(), &limits, now(), count),
        )
        .await
        .expect("store the grant");
    }
}

/// A client's websocket, without the SDK in between.
struct Socket<'a> {
    env: &'a TestEnvironment,
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl<'a> Socket<'a> {
    async fn open(env: &'a TestEnvironment, user: &TestUser, protocol: Option<&str>) -> Self {
        let (token, uri) = token_and_ws_uri(env, user).await;
        let bearer = format!("Bearer {token}");
        let mut request = ClientRequestBuilder::new(uri).with_header("Authorization", bearer);
        if let Some(protocol) = protocol {
            request = request.with_sub_protocol(protocol);
        }
        let (ws, _) = connect_async(request).await.expect("upgrade");
        Self { env, ws }
    }

    async fn send(&mut self, frame: String) {
        let frame = tungstenite::Message::Text(frame.into());
        self.ws.send(frame).await.expect("send");
    }

    /// The next DIDComm message within `wait`.
    async fn next(&mut self, wait: Duration) -> Option<Message> {
        timeout(wait, async {
            loop {
                let frame = self.ws.next().await.expect("open").expect("frame");
                if let tungstenite::Message::Text(text) = frame {
                    let message = self.env.atm.unpack(&text).await.expect("unpack").0;
                    return message;
                }
            }
        })
        .await
        .ok()
    }

    /// The code of the next problem report.
    async fn refusal(&mut self, wait: Duration) -> String {
        self.report(wait).await["code"].as_str().unwrap().into()
    }

    async fn report(&mut self, wait: Duration) -> Value {
        let until = Instant::now() + wait;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let message = self.next(left).await.expect("a problem report");
            if message.typ == REPORT {
                return message.body;
            }
        }
    }

    /// The next mux event of the kind `event`.
    async fn event(&mut self, event: &str, wait: Duration) -> Value {
        let until = Instant::now() + wait;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let Some(message) = self.next(left).await else {
                panic!("no {event} event");
            };
            if message.body["payload"]["event"] == event {
                return message.body["payload"].clone();
            }
        }
    }
}

const SOON: Duration = Duration::from_secs(5);

/// `body` as a message to the mediator, encrypted by the key of `from`.
async fn to_mediator(
    env: &TestEnvironment,
    (from, secrets): (&str, &[Secret]),
    message: Message,
) -> String {
    let mediator = env.mediator.did();
    let document = env.tdk.did_resolver().resolve(mediator).await.unwrap().doc;
    let kid = document.find_key_agreement(None)[0].to_string();
    let kid = if kid.starts_with('#') {
        format!("{mediator}{kid}")
    } else {
        kid
    };
    let method = document.get_verification_method(&kid).unwrap();
    let public = method.decode_public_key().unwrap().1;
    let public = PublicKeyAgreement::from_raw_bytes(Curve::X25519, &public).unwrap();
    let secret = secrets.iter().find(|s| s.id.ends_with("#key-2")).unwrap();
    let private =
        PrivateKeyAgreement::from_raw_bytes(Curve::X25519, secret.get_private_bytes()).unwrap();
    assert!(secret.id.starts_with(from));
    encrypt::authcrypt(
        &message.to_json().unwrap(),
        &secret.id,
        &private,
        &[(kid.as_str(), &public)],
    )
    .expect("encrypt")
}

fn message(env: &TestEnvironment, typ: &str, from: &str, body: Value) -> Message {
    let mut message = Message::build(Uuid::new_v4().to_string(), typ.to_string(), body)
        .from(from.to_string())
        .to(env.mediator.did().to_string())
        .created_time(now())
        .expires_time(now() + 60)
        .finalize();
    // Only live messages may ask the mediator for something.
    let direct = json!("all");
    message.extra.insert("return_route".into(), direct);
    message
}

/// An encrypted message to `to`, which nobody opens, marked with `text` for
/// [`inbox`].
fn letter((_, secrets): (&str, &[Secret]), to: &str, text: &str) -> String {
    let secret = secrets.iter().find(|s| s.id.ends_with("#key-2")).unwrap();
    let private =
        PrivateKeyAgreement::from_raw_bytes(Curve::X25519, secret.get_private_bytes()).unwrap();
    let public =
        PublicKeyAgreement::from_raw_bytes(Curve::X25519, secret.get_public_bytes()).unwrap();
    let kid = format!("{to}#key-2");
    let to = [(kid.as_str(), &public)];
    let sealed = encrypt::authcrypt(b"{}", &secret.id, &private, &to).expect("encrypt");
    let mut sealed: Value = serde_json::from_str(&sealed).unwrap();
    sealed["text"] = json!(text);
    sealed.to_string()
}

/// A forward of a [`letter`] to `next` by `from`.
async fn forward(env: &TestEnvironment, from: (&str, &[Secret]), next: &str, text: &str) -> String {
    let content = letter(from, next, text);
    let typ = "https://didcomm.org/routing/2.0/forward";
    let mut message = message(env, typ, from.0, json!({ "next": next }));
    message.attachments = Some(vec![Attachment::base64(b64(content.as_bytes())).finalize()]);
    to_mediator(env, from, message).await
}

fn keys(user: &TestUser) -> (&str, &[Secret]) {
    (&user.did, &user.secrets)
}

/// The letters in the inbox of `did`, in the order they were stored.
async fn inbox(env: &TestEnvironment, did: &str) -> Vec<String> {
    let options = FetchOptions {
        limit: 100,
        ..Default::default()
    };
    let store = env.mediator.store();
    let found = store
        .fetch_messages("test", &did_hash(did), &options)
        .await
        .expect("fetch");
    let letters = found.success.into_iter().filter_map(|m| m.msg);
    letters
        .map(|m| {
            serde_json::from_str::<Value>(&m).expect("JSON")["text"]
                .as_str()
                .unwrap()
                .into()
        })
        .collect()
}

async fn arrives(env: &TestEnvironment, did: &str, count: usize, wait: Duration) -> Vec<String> {
    let arrived = poll_until(wait, async || {
        let inbox = inbox(env, did).await;
        (inbox.len() >= count).then_some(inbox)
    });
    arrived.await.expect("the messages arrive")
}

/// Forwards to recipients on silent hosts wait on their own: what the client
/// sends next is not held up, and each is refused in the end.
#[tokio::test]
async fn slow_recipients_hold_up_nobody_else() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b).await;
    let alice = env.add_user("alice").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();
    let mut socket = Socket::open(&env, &alice, None).await;

    let started = Instant::now();
    for n in 0..20 {
        let next = hosts.silent(&format!("slow{n}"), None);
        let slow = forward(&env, keys(&alice), &next, "slow").await;
        socket.send(slow).await;
    }
    let quick = forward(&env, keys(&alice), &bob.did, "quick").await;
    socket.send(quick).await;
    arrives(&env, &bob.did, 1, Duration::from_secs(3)).await;
    for _ in 0..20 {
        let code = socket.refusal(Duration::from_secs(25)).await;
        assert!(code.ends_with("did.resolve"), "{code}");
    }
    assert!(started.elapsed() < Duration::from_secs(25));
}

/// Messages to one recipient arrive in the order they were sent, though some
/// waited for its document and others found it in the cache; also from a
/// connection that was closed meanwhile.
#[tokio::test]
async fn messages_to_one_recipient_keep_their_order() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b).await;
    let alice = env.add_user("alice").await.unwrap();
    let carol = WebUser::new(&env, &hosts, "carol").await;
    carol.add_account(&env).await;

    let mut socket = Socket::open(&env, &alice, None).await;
    let mut expected = vec![];
    for n in 0..20 {
        if n == 10 {
            hosts.answer(&carol.did);
            socket.ws.close(None).await.expect("close");
            socket = Socket::open(&env, &alice, None).await;
        }
        let text = format!("message {n}");
        let frame = forward(&env, keys(&alice), &carol.did, &text).await;
        socket.send(frame).await;
        if n == 9 {
            // Read by the mediator before the connection closes.
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(inbox(&env, &carol.did).await.is_empty());
        }
        expected.push(text);
    }
    assert_eq!(arrives(&env, &carol.did, 20, SOON).await, expected);
}

/// The sender's rights and its share of the queue are checked again once the
/// message has waited.
#[tokio::test]
async fn a_message_that_waited_is_checked_again() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b.queue_send_limit_per_peer(1)).await;
    let alice = env.add_user("alice").await.unwrap();
    let carol = WebUser::new(&env, &hosts, "carol").await;
    let dave = WebUser::new(&env, &hosts, "dave").await;
    let mut socket = Socket::open(&env, &alice, None).await;
    for user in [&carol, &dave] {
        user.add_account(&env).await;
    }

    // Two pass the limit of one before the wait, and one after it.
    for text in ["first", "second"] {
        let frame = forward(&env, keys(&alice), &carol.did, text).await;
        socket.send(frame).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    hosts.answer(&carol.did);
    let code = socket.refusal(SOON).await;
    assert!(code.contains("limits.queue"), "{code}");
    assert_eq!(inbox(&env, &carol.did).await, ["first"]);

    // Alice may no longer send when Dave's document arrives.
    let frame = forward(&env, keys(&alice), &dave.did, "too late").await;
    socket.send(frame).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut acls = acl::allow_all();
    acls.set_send_forwarded(false, false, true).unwrap();
    let store = env.mediator.store();
    store.set_did_acl(&alice.did_hash(), &acls).await.unwrap();
    hosts.answer(&dave.did);
    let code = socket.refusal(SOON).await;
    assert!(code.contains("authorization.send_forwarded"), "{code}");
    assert!(inbox(&env, &dave.did).await.is_empty());
}

/// So is a mux member's place on the connection.
#[tokio::test]
async fn a_member_that_left_meanwhile_sends_nothing() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b.mux_enabled(true)).await;
    let device = env.add_user("device").await.unwrap();
    let member = env.add_user("member").await.unwrap();
    let carol = WebUser::new(&env, &hosts, "carol").await;
    carol.add_account(&env).await;
    crate::common::store_grant(&env, &member, &device, &["send"]).await;
    let mut socket = Socket::open(&env, &device, Some("didcomm-mux")).await;
    socket.event("attached", SOON).await;

    let frame = forward(&env, keys(&member), &carol.did, "too late").await;
    socket.send(frame).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // As the member itself, on its own connection.
    let payload = json!({ "as": "member", "dids": [device.did] });
    let typ = "https://trusttasks.org/spec/messaging/mux/revoke/0.1";
    let task = crate::common::signed_task(&member, typ, env.mediator.did(), payload).await;
    let mut own = Socket::open(&env, &member, None).await;
    let task = message(
        &env,
        affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE,
        &member.did,
        task,
    );
    own.send(to_mediator(&env, keys(&member), task).await).await;
    let mut reason = json!("superseded");
    while reason == "superseded" {
        reason = socket.event("detached", SOON).await["dids"][0]["reason"].clone();
    }
    assert_eq!(reason, "revokedByMember");

    hosts.answer(&carol.did);
    let code = socket.refusal(SOON).await;
    assert!(code.contains("delivery.refused"), "{code}");
    assert!(inbox(&env, &carol.did).await.is_empty());
}

/// The number of mediators a relayed message has passed is kept while it
/// waits.
#[tokio::test]
async fn the_hop_count_is_kept_across_the_wait() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b.relay_mode(RelayMode::Rewrap)).await;
    let alice = env.add_user("alice").await.unwrap();
    let mut socket = Socket::open(&env, &alice, None).await;

    for (hops, refused) in [(1000, true), (0, false)] {
        let elsewhere = WebUser::new(&env, &hosts, "elsewhere").await;
        let next = elsewhere.did;
        let document = hosts.0.lock().unwrap()[&next].document.clone();
        let mut document = serde_json::to_value(document).unwrap();
        document["service"] = json!([{
            "id": format!("{next}#didcomm"),
            "type": "DIDCommMessaging",
            "serviceEndpoint": { "uri": "http://127.0.0.1:9/" },
        }]);
        hosts.put(&next, Some(serde_json::from_value(document).unwrap()));
        let inner = forward(&env, keys(&alice), &next, "x").await;
        // The layer of a peer mediator.
        let typ = "https://didcomm.org/routing/2.0/forward";
        let body = json!({ "next": env.mediator.did() });
        let mut layer = message(&env, typ, &alice.did, body);
        layer.extra.insert("hop_count".into(), json!(hops));
        layer.attachments = Some(vec![Attachment::base64(b64(inner.as_bytes())).finalize()]);
        socket
            .send(to_mediator(&env, keys(&alice), layer).await)
            .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        hosts.answer(&next);
        if refused {
            let code = socket.refusal(SOON).await;
            assert!(code.contains("loop_detected"), "{code}");
        } else {
            let next = socket.next(Duration::from_secs(1)).await;
            assert!(next.is_none(), "{next:?}");
        }
    }
}

/// Between two mediators, messages whose recipient is on a silent host hold up
/// neither other senders nor their own sender's next one.
#[tokio::test]
async fn slow_recipients_hold_up_no_relay() {
    slow_recipients_behind_a_relay(false).await;
}

#[tokio::test]
async fn slow_recipients_hold_up_no_relay_socket() {
    slow_recipients_behind_a_relay(true).await;
}

async fn slow_recipients_behind_a_relay(websocket: bool) {
    let hosts = Hosts::default();
    let near = environment(&hosts, |b| match websocket {
        true => b.forwarding_ws_threshold(0),
        false => b,
    });
    let near = near.await;
    let far = environment(&hosts, |b| b.enable_inter_mediator_relay(true)).await;
    let alice = near.add_user("alice").await.unwrap();
    let dave = near.add_user("dave").await.unwrap();
    let bob = far.add_user("bob").await.unwrap();
    let mut from_alice = Socket::open(&near, &alice, None).await;
    let mut from_dave = Socket::open(&near, &dave, None).await;
    let relayed = async |by: &TestUser, next: &str, text: &str| {
        let inner = forward(&far, keys(by), next, text).await;
        let typ = "https://didcomm.org/routing/2.0/forward";
        let body = json!({ "next": far.mediator.did() });
        let mut outer = message(&near, typ, &by.did, body);
        outer.attachments = Some(vec![Attachment::base64(b64(inner.as_bytes())).finalize()]);
        to_mediator(&near, keys(by), outer).await
    };

    for n in 0..5 {
        let slow = hosts.silent(&format!("slow{n}"), None);
        from_alice.send(relayed(&alice, &slow, "slow").await).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    from_alice
        .send(relayed(&alice, &bob.did, "own").await)
        .await;
    from_dave
        .send(relayed(&dave, &bob.did, "other").await)
        .await;
    arrives(&far, &bob.did, 1, Duration::from_secs(2)).await;
    let arrived = arrives(&far, &bob.did, 2, Duration::from_secs(10)).await;
    assert_eq!(arrived, ["other", "own"]);
}

/// Reads a document from a resolver's cache, or puts it there.
type Cached = Arc<dyn Fn([u64; 2], DidDocument) -> BoxFuture<'static, ()> + Send + Sync>;

/// A mediator that relays, and its resolver's cache.
async fn relaying(hosts: &Hosts) -> (TestEnvironment, Cached) {
    let cached: Arc<Mutex<Option<Cached>>> = Default::default();
    let env = environment(hosts, |b| {
        let cached = cached.clone();
        b.enable_inter_mediator_relay(true).did_resolver_hook(
            move |client: &mut DIDCacheClient| -> Result<(), DIDCacheError> {
                let cache = client.get_cache();
                *cached.lock().unwrap() = Some(Arc::new(move |key, document| {
                    let cache = cache.clone();
                    Box::pin(async move {
                        cache.get_with(key, async { document }).await;
                    })
                }));
                Ok(())
            },
        )
    });
    let env = env.await;
    let cached = cached.lock().unwrap().take().unwrap();
    (env, cached)
}

/// Have Alice's mediator `near` relay a message marked `text` through `far`,
/// from `from` to `next`.
async fn relay(
    near: &TestEnvironment,
    far: &TestEnvironment,
    from: (&str, &[Secret]),
    next: &str,
    text: &str,
) {
    let alice = near.add_user("alice").await.unwrap();
    let typ = "https://didcomm.org/routing/2.0/forward";
    let inner = forward(far, from, next, text).await;
    let body = json!({ "next": far.mediator.did() });
    let mut outer = message(near, typ, &alice.did, body);
    outer.attachments = Some(vec![Attachment::base64(b64(inner.as_bytes())).finalize()]);
    let mut socket = Socket::open(near, &alice, None).await;
    socket
        .send(to_mediator(near, keys(&alice), outer).await)
        .await;
}

/// A message from `from`, relayed by `near`, reaches Bob at `far` in the end.
async fn relayed_from_arrives(near: &TestEnvironment, far: &TestEnvironment, from: &WebUser) {
    let bob = far.add_user("bob").await.unwrap();
    relay(near, far, (&from.did, &from.secrets), &bob.did, "relayed").await;
    arrives(far, &bob.did, 1, Duration::from_secs(40)).await;
}

/// Carol has moved to another mediator but still has her account at the old
/// one. A relayed message goes on to the new one, though her host needs 4 s to
/// say so.
#[tokio::test]
async fn a_relayed_message_follows_its_recipient() {
    let hosts = Hosts::default();
    let near = environment(&hosts, |b| b).await;
    let old = environment(&hosts, |b| b.enable_inter_mediator_relay(true)).await;
    let new = environment(&hosts, |b| b.enable_inter_mediator_relay(true)).await;
    let carol = WebUser::new(&new, &hosts, "carol").await;
    carol.add_account(&old).await;
    carol.add_account(&new).await;
    let document = hosts.0.lock().unwrap()[&carol.did].document.clone();
    let mut document = serde_json::to_value(document.unwrap()).unwrap();
    document["service"] = json!([{
        "id": format!("{}#service", carol.did),
        "type": "DIDCommMessaging",
        "serviceEndpoint": { "uri": new.mediator.did(), "accept": ["didcomm/v2"] },
    }]);
    hosts.put(&carol.did, Some(serde_json::from_value(document).unwrap()));
    hosts.answer_in(&carol.did, Duration::from_secs(4));

    let dave = near.add_user("dave").await.unwrap();
    relay(&near, &old, keys(&dave), &carol.did, "moved").await;
    // Delivered directly, it no longer has the mark `inbox` reads.
    let stored = async |env: &TestEnvironment| {
        let store = env.mediator.store();
        let (options, hash) = (FetchOptions::default(), did_hash(&carol.did));
        let found = store.fetch_messages("test", &hash, &options);
        found.await.unwrap().success.len()
    };
    let arrived = poll_until(Duration::from_secs(40), async || {
        (stored(&new).await == 1).then_some(())
    });
    arrived.await.expect("the message at the new mediator");
    assert_eq!(stored(&old).await, 0);
}

/// A recipient with an account here gets its relayed messages, once each,
/// although its host never answers; and after the first without a delay.
#[tokio::test]
async fn a_relayed_message_reaches_an_account_on_a_dead_host() {
    let hosts = Hosts::default();
    let near = environment(&hosts, |b| b).await;
    let far = environment(&hosts, |b| b.enable_inter_mediator_relay(true)).await;
    let carol = WebUser::new(&near, &hosts, "carol").await;
    carol.add_account(&far).await;
    let dave = near.add_user("dave").await.unwrap();
    relay(&near, &far, keys(&dave), &carol.did, "first").await;
    let started = Instant::now();
    arrives(&far, &carol.did, 1, Duration::from_secs(45)).await;
    assert!(started.elapsed() > Duration::from_secs(20), "{started:?}");
    let erin = near.add_user("erin").await.unwrap();
    relay(&near, &far, keys(&erin), &carol.did, "second").await;
    arrives(&far, &carol.did, 2, Duration::from_secs(3)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(inbox(&far, &carol.did).await, ["first", "second"]);
}

/// A relayed message arrives although its sender's host needs longer than it
/// may wait, and the mediator's cache has no room for the document.
#[tokio::test]
async fn a_relayed_message_from_a_slow_host_arrives() {
    let hosts = Hosts::default();
    let near = environment(&hosts, |b| b).await;
    let (far, cached) = relaying(&hosts).await;
    let carol = WebUser::new(&near, &hosts, "carol").await;
    // Done between two attempts: a document just looked up is in the cache for
    // a moment even when it is full.
    hosts.answer_in(&carol.did, Duration::from_secs(2));

    // Full of documents that are in constant use.
    let busy = tokio::spawn(async move {
        loop {
            for n in 0..1000_u64 {
                let filler = DidDocument::new(&format!("did:web:busy.example:{n}")).unwrap();
                cached([n, n], filler).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    relayed_from_arrives(&near, &far, &carol).await;
    busy.abort();
}

/// Carol, who has an account at `far`, has changed her keys: `far` still has
/// her old document, and her host needs 4 s for the new one.
async fn with_changed_keys(hosts: &Hosts, far: &TestEnvironment, cached: &Cached) -> WebUser {
    let before = WebUser::new(far, hosts, "before").await;
    let carol = WebUser::new(far, hosts, "carol").await;
    carol.add_account(far).await;
    let old = hosts.0.lock().unwrap()[&before.did].document.clone();
    let old = serde_json::to_string(&old.unwrap()).unwrap();
    let old = old
        .replace(&before.did, &carol.did)
        .replace("#key-", "#old-");
    let key = DIDCacheClient::hash_did(&carol.did);
    let old = serde_json::from_str(&old).unwrap();
    cached(key, old).await;
    hosts.answer_in(&carol.did, Duration::from_secs(4));
    carol
}

/// A look-up that did not end in time is no final answer: a relayed message
/// signed with a new key arrives although the sender's host is slow.
#[tokio::test]
async fn a_relayed_message_with_a_new_key_arrives() {
    let hosts = Hosts::default();
    let near = environment(&hosts, |b| b).await;
    let (far, cached) = relaying(&hosts).await;
    let carol = with_changed_keys(&hosts, &far, &cached).await;
    relayed_from_arrives(&near, &far, &carol).await;
}

/// The same over TSP: every refusal before the message is taken asks for
/// another attempt.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn a_relayed_tsp_message_with_a_new_key_arrives() {
    use affinidi_tsp::{DidVidResolver, MessageType, message::direct, message::routed};

    let hosts = Hosts::default();
    let (far, cached) = relaying(&hosts).await;
    let bob = far.add_user("bob").await.unwrap();
    let carol = with_changed_keys(&hosts, &far, &cached).await;
    let signing: [u8; 32] = carol.secret("#key-1").get_private_bytes()[..32]
        .try_into()
        .unwrap();
    let keys_of = DidVidResolver::new(far.tdk.did_resolver().clone());
    let key = async |did: &str| keys_of.resolve_did(did).await.unwrap().encryption_key;
    let (to_bob, to_far) = (key(&bob.did).await, key(far.mediator.did()).await);
    let direct = MessageType::Direct;
    let inner = direct::pack(b"x", direct, &carol.did, &bob.did, &signing, &to_bob).unwrap();
    let route = [bob.did.clone()];
    let to = far.mediator.did();
    let layer =
        routed::pack_routed(&inner.bytes, &route, &carol.did, to, &signing, &to_far).unwrap();

    let http = reqwest::Client::new();
    let url = format!("{}inbound", far.mediator.endpoint());
    let mut refused = 0;
    let taken = async {
        loop {
            let post = http.post(&url).header("Content-Type", "application/tsp");
            let answer = post.body(layer.bytes.clone()).send().await.unwrap();
            let status = answer.status();
            if status.is_success() {
                return;
            }
            let why = answer.text().await.unwrap();
            assert!(status.is_server_error(), "{status}: {why}");
            refused += 1;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    };
    timeout(Duration::from_secs(20), taken)
        .await
        .expect("taken");
    assert!(refused > 1, "{refused} refusals");
}

/// After a failed look-up, the answer does not tell whether the next hop has
/// an account here.
#[tokio::test]
async fn a_failed_look_up_tells_nothing_about_accounts() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b).await;
    let alice = env.add_user("alice").await.unwrap();
    let mut socket = Socket::open(&env, &alice, None).await;
    let mut answers = vec![];
    for has_account in [true, false] {
        let next = hosts.silent("gone", None);
        hosts.answer(&next);
        if has_account {
            let mut acls = acl::allow_all();
            acls.set_receive_forwarded(false, false, true).unwrap();
            let store = env.mediator.store();
            let hash = did_hash(&next);
            store.account_add(&hash, &acls, None).await.unwrap();
        }
        let frame = forward(&env, keys(&alice), &next, "x").await;
        socket.send(frame).await;
        answers.push(socket.report(SOON).await);
    }
    assert_eq!(answers[0], answers[1]);
    assert!(
        answers[0]["code"]
            .as_str()
            .unwrap()
            .ends_with("did.resolve")
    );
}

/// Frames in the names of DIDs on silent hosts cost the connection's other
/// messages moments: one name at most once a minute, many names 5 s in all.
#[tokio::test]
async fn slow_senders_hold_up_others_for_moments() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b.mux_enabled(true)).await;
    let device = env.add_user("device").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();
    let mut socket = Socket::open(&env, &device, Some("didcomm-mux")).await;
    socket.event("ready", SOON).await;

    let slow = WebUser::new(&env, &hosts, "member").await;
    let mut frames = vec![];
    for _ in 0..30 {
        let from = (slow.did.as_str(), slow.secrets.as_slice());
        frames.push(forward(&env, from, &bob.did, "slow").await);
    }
    let started = Instant::now();
    for frame in frames {
        socket.send(frame).await;
    }
    let own = forward(&env, keys(&device), &bob.did, "one name").await;
    socket.send(own).await;
    arrives(&env, &bob.did, 1, Duration::from_secs(10)).await;
    assert!(started.elapsed() < Duration::from_secs(3), "{started:?}");

    let mut frames = vec![];
    for n in 0..30 {
        let name = WebUser::new(&env, &hosts, &format!("name{n}")).await;
        let from = (name.did.as_str(), name.secrets.as_slice());
        frames.push(forward(&env, from, &bob.did, "slow").await);
    }
    let started = Instant::now();
    for frame in frames {
        socket.send(frame).await;
    }
    let own = forward(&env, keys(&device), &bob.did, "many names").await;
    socket.send(own).await;
    let arrived = arrives(&env, &bob.did, 2, Duration::from_secs(15)).await;
    assert!(started.elapsed() < Duration::from_secs(7), "{started:?}");
    assert_eq!(arrived, ["one name", "many names"]);
}

/// TSP messages whose recipient's keys must be looked up wait like forwards.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn a_slow_tsp_recipient_holds_up_nobody_else() {
    use affinidi_messaging_mediator_common::store::types::AccountUpdate;

    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b).await;
    let alice = env.add_user("alice").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();
    let carol = WebUser::new(&env, &hosts, "carol").await;
    carol.add_account(&env).await;
    let update = AccountUpdate {
        require_pq: Some(true),
        ..Default::default()
    };
    let store = env.mediator.store();
    let hash = did_hash(&carol.did);
    store.account_update(&hash, &update).await.unwrap();

    // Alice knows Carol's document already.
    let document = hosts.0.lock().unwrap()[&carol.did].document.clone();
    let mut resolver = env.tdk.did_resolver().clone();
    resolver
        .add_did_document(&carol.did, document.unwrap())
        .await;
    env.relationship_store
        .set(&alice.did, &carol.did, RelationshipState::Bidirectional)
        .await
        .unwrap();
    let mut socket = Socket::open(&env, &alice, None).await;
    for _ in 0..5 {
        let tsp = env.atm.tsp();
        let slow = tsp.pack(&alice.profile, &carol.did, b"slow").await;
        let slow = tungstenite::Message::Binary(slow.expect("pack").into());
        socket.ws.send(slow).await.expect("send");
    }
    let quick = forward(&env, keys(&alice), &bob.did, "quick").await;
    socket.send(quick).await;
    arrives(&env, &bob.did, 1, Duration::from_secs(1)).await;
}

/// A raw TSP socket stays open when a message is refused because of its
/// recipient, and closes when the frame itself is at fault.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn a_tsp_socket_survives_a_refused_recipient() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b).await;
    let alice = env.add_user("alice").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();
    let kinds = vec![
        (PeerKeyRole::Verification, KeyType::Ed25519),
        (PeerKeyRole::Encryption, KeyType::X25519),
    ];
    let stranger = PeerDid::generate_did_peer(kinds, None).unwrap().0;
    let store = env.mediator.store();
    for to in [&stranger, &bob.did] {
        env.relationship_store
            .set(&alice.did, to, RelationshipState::Bidirectional)
            .await
            .unwrap();
    }
    let mut socket = Socket::open(&env, &alice, Some("tsp")).await;
    let tsp = env.atm.tsp();
    for to in [&stranger, &bob.did] {
        let frame = tsp.pack(&alice.profile, to, b"x").await.expect("pack");
        let frame = tungstenite::Message::Binary(frame.into());
        socket.ws.send(frame).await.expect("send");
    }
    let stored = poll_until(SOON, async || {
        let options = FetchOptions::default();
        let bob = bob.did_hash();
        let found = store.fetch_messages("test", &bob, &options).await;
        (found.unwrap().success.len() == 1).then_some(())
    });
    stored.await.expect("the second message");

    env.relationship_store
        .set(&bob.did, &alice.did, RelationshipState::Bidirectional)
        .await
        .unwrap();
    let not_hers = tsp
        .pack(&bob.profile, &alice.did, b"x")
        .await
        .expect("pack");
    let not_hers = tungstenite::Message::Binary(not_hers.into());
    socket.ws.send(not_hers).await.expect("send");
    let closed = timeout(SOON, async {
        loop {
            if let tungstenite::Message::Close(why) = socket.ws.next().await.unwrap().unwrap() {
                return why.unwrap();
            }
        }
    });
    assert_eq!(u16::from(closed.await.expect("a close").code), 1008);
}

/// A mux connection opens at once though the host of a DID that granted it is
/// silent. That DID can do nothing until its grant is checked, and is told to
/// try again.
#[tokio::test]
async fn a_mux_connection_does_not_wait_for_slow_members() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b.mux_enabled(true)).await;
    let device = env.add_user("device").await.unwrap();
    let known = env.add_user("known").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();
    crate::common::store_grant(&env, &known, &device, &["send"]).await;
    let (never, later) = (
        WebUser::new(&env, &hosts, "never").await,
        WebUser::new(&env, &hosts, "later").await,
    );
    for member in [&never, &later] {
        let scope = ["send", "receive", "pickup", "delete"];
        member.grant(&env, &device, &scope).await;
    }

    let started = Instant::now();
    let mut socket = Socket::open(&env, &device, Some("didcomm-mux")).await;
    socket.event("ready", SOON).await;
    assert!(started.elapsed() < Duration::from_secs(2), "{started:?}");
    let members = socket.event("attached", SOON).await;
    assert_eq!(members["dids"].as_array().unwrap().len(), 1, "{members}");
    assert_eq!(members["dids"][0]["did"], json!(known.did));

    let ask = |typ: &str, body: Value| {
        let message = message(&env, typ, &device.did, body);
        to_mediator(&env, keys(&device), message)
    };
    let status = "https://didcomm.org/messagepickup/3.0/status-request";
    let status = ask(status, json!({ "recipient_did": later.did })).await;
    let delivery = ask(
        "https://didcomm.org/messagepickup/3.0/delivery-request",
        json!({ "recipient_did": later.did, "limit": 10 }),
    )
    .await;
    let received = ask(
        "https://didcomm.org/messagepickup/3.0/messages-received",
        json!({ "message_id_list": ["0".repeat(64)] }),
    )
    .await;
    for frame in [status, delivery, received] {
        socket.send(frame).await;
        let code = socket.refusal(SOON).await;
        assert!(code.ends_with("did.resolve"), "{code}");
    }

    hosts.answer(&later.did);
    let joined = socket.event("attached", SOON).await;
    assert_eq!(joined["dids"][0]["did"], json!(later.did), "{joined}");
    let from = (later.did.as_str(), later.secrets.as_slice());
    let frame = forward(&env, from, &bob.did, "checked").await;
    socket.send(frame).await;
    assert_eq!(arrives(&env, &bob.did, 1, SOON).await, ["checked"]);

    let left = socket.event("detached", Duration::from_secs(10)).await;
    assert_eq!(left["dids"][0]["did"], json!(never.did), "{left}");
    assert_eq!(left["dids"][0]["reason"], "resolutionFailed");
}

/// A frame by a member whose grant is still being checked is refused for now.
#[tokio::test]
async fn an_unchecked_member_sends_nothing() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b.mux_enabled(true)).await;
    let device = env.add_user("device").await.unwrap();
    let bob = env.add_user("bob").await.unwrap();
    let member = WebUser::new(&env, &hosts, "member").await;
    member.grant(&env, &device, &["send"]).await;
    let mut socket = Socket::open(&env, &device, Some("didcomm-mux")).await;
    socket.event("ready", SOON).await;

    let mut direct = message(&env, REPORT, &member.did, json!({}));
    direct.to = Some(vec![bob.did.clone()]);
    let known = &bob.secrets;
    let public = known.iter().find(|s| s.id.ends_with("#key-2")).unwrap();
    let key = PublicKeyAgreement::from_raw_bytes(Curve::X25519, public.get_public_bytes()).unwrap();
    let secret = member.secret("#key-2");
    let private =
        PrivateKeyAgreement::from_raw_bytes(Curve::X25519, secret.get_private_bytes()).unwrap();
    // Not addressed to the mediator, which so looks up no sender for it.
    let frame = encrypt::authcrypt(
        &direct.to_json().unwrap(),
        &secret.id,
        &private,
        &[(public.id.as_str(), &key)],
    )
    .unwrap();
    socket.send(frame).await;
    let code = socket.refusal(SOON).await;
    assert!(code.ends_with("did.resolve"), "{code}");
    assert!(inbox(&env, &bob.did).await.is_empty());
}

/// An attach with a member on a silent host is answered within its time, and
/// the other members in it are attached.
#[tokio::test]
async fn an_attach_does_not_wait_for_a_slow_member() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b.mux_enabled(true)).await;
    let device = env.add_user("device").await.unwrap();
    let mut socket = Socket::open(&env, &device, Some("didcomm-mux")).await;
    let ready = socket.event("ready", SOON).await;

    let mut statements = vec![];
    for name in ["slow", "quick"] {
        let member = WebUser::new(&env, &hosts, name).await;
        member.add_account(&env).await;
        if name == "quick" {
            hosts.answer(&member.did);
        }
        let statement = json!({
            "type": "muxAttach", "issuer": member.did, "audience": env.mediator.did(),
            "principal": device.did, "sessionId": ready["sessionId"],
            "muxNonce": ready["muxNonce"], "scope": ["receive"],
            "iat": now(), "exp": now() + 600,
        });
        statements.push(member.sign(statement).await);
    }
    let typ = "https://trusttasks.org/spec/messaging/mux/attach/0.1";
    let payload = json!({ "attachments": statements });
    let task = crate::common::signed_task(&device, typ, env.mediator.did(), payload).await;
    let envelope = affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE;
    let task = message(&env, envelope, &device.did, task);
    let started = Instant::now();
    socket
        .send(to_mediator(&env, keys(&device), task).await)
        .await;
    let joined = socket.event("attached", Duration::from_secs(30)).await;
    assert_eq!(joined["dids"].as_array().unwrap().len(), 1, "{joined}");
    assert!(started.elapsed() < Duration::from_secs(7), "{started:?}");
    // The answer waits in the inbox.
    let options = FetchOptions::default();
    let answer = poll_until(SOON, async || {
        let found = env.atm.fetch_messages(&device.profile, &options).await;
        let answer = found.unwrap().success.pop()?.msg?;
        let answer = env.atm.unpack(&answer).await.unwrap().0.body;
        Some(answer["payload"]["results"].clone())
    });
    let answer = answer.await.expect("an answer");
    assert_eq!(answer[0]["status"], "refused", "{answer}");
    let code = answer[0]["code"].as_str().unwrap();
    assert!(code.ends_with("didUnresolvable"), "{answer}");
    assert_eq!(answer[1]["status"], "attached", "{answer}");
}

/// The mediator stops though frames wait for a silent host.
#[tokio::test]
async fn a_waiting_frame_does_not_keep_the_mediator_running() {
    let hosts = Hosts::default();
    let env = environment(&hosts, |b| b).await;
    let alice = env.add_user("alice").await.unwrap();
    let mut socket = Socket::open(&env, &alice, None).await;
    let next = hosts.silent("slow", None);
    let slow = forward(&env, keys(&alice), &next, "slow").await;
    socket.send(slow).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = Instant::now();
    env.shutdown().await.expect("shutdown");
    assert!(started.elapsed() < Duration::from_secs(10), "{started:?}");
}
