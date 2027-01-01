//! The mediator's INFO-and-above logs name a customer by a keyed pseudonym,
//! never by raw DID or by its SHA-256 (which anyone holding the DID can
//! compute). Nor can a queued next-hop address add a line of its own, and what
//! a client sent is repeated on one line, up to a fixed length.
//!
//! Installs a process-wide subscriber that captures the mediator's log lines,
//! so this binary keeps a process of its own.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use affinidi_crypto::jose::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
use affinidi_did_common::document::DocumentExt;
use affinidi_messaging_didcomm::jwe::encrypt;
use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator::store::MemoryStore;
use affinidi_messaging_mediator_common::{
    did_identity::did_hash,
    log_pseudonym,
    store::{prelude::*, types::ForwardQueueEntry},
    tasks::forwarding::{ForwardingConfig, ForwardingProcessor, SystemMessagePacker},
};
use affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE;
use affinidi_messaging_test_mediator::{TestEnvironment, TestMediator, TestUser};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::{self, ClientRequestBuilder};
use uuid::Uuid;

const PICKUP: &str = "https://didcomm.org/messagepickup/3.0";

/// Everything the mediator crates log at INFO and above.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Capture {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture() -> &'static Capture {
    static CAPTURE: OnceLock<Capture> = OnceLock::new();
    CAPTURE.get_or_init(|| {
        let capture = Capture::default();
        let writer = capture.clone();
        // Mediator crates only: the SDK client in this process may log DIDs.
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "affinidi_messaging_mediator=info",
            ))
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .init();
        capture
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn to_mediator(env: &TestEnvironment, from: &TestUser, typ: &str, body: Value) -> Message {
    let mut msg = Message::build(Uuid::new_v4().to_string(), typ.to_string(), body)
        .from(from.did.clone())
        .to(env.mediator.did().to_string())
        .created_time(now())
        .expires_time(now() + 60)
        .finalize();
    msg.extra.insert("return_route".into(), json!("all"));
    msg
}

/// Authcrypt `msg` from `user` and POST it to `/inbound`. Returns the status.
async fn post(env: &TestEnvironment, user: &TestUser, msg: &Message) -> u16 {
    let packed = env
        .atm
        .pack_encrypted(msg, env.mediator.did(), Some(&user.did), None)
        .await
        .expect("authcrypt")
        .0;
    let tokens = env
        .tdk
        .authentication()
        .authenticate(user.did.clone(), env.mediator.did().to_string(), 3, None)
        .await
        .expect("authenticate");
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("client")
        .post(format!("{}inbound", env.mediator.endpoint()))
        .bearer_auth(&tokens.access_token)
        .header("content-type", "application/json")
        .body(packed)
        .send()
        .await
        .expect("POST /inbound")
        .status()
        .as_u16()
}

#[tokio::test]
async fn ping_and_pickup_log_the_sender_pseudonym_not_the_did() {
    let logs = capture();
    let env = TestEnvironment::new(TestMediator::spawn().await.expect("spawn mediator"))
        .await
        .expect("environment");
    let alice = env.add_user("log-privacy-alice").await.unwrap();

    let requests = [
        (
            "https://didcomm.org/trust-ping/2.0/ping".to_string(),
            json!({ "response_requested": true }),
        ),
        (
            "https://didcomm.org/discover-features/2.0/queries".to_string(),
            json!({ "queries": [{ "feature-type": "protocol", "match": "*" }] }),
        ),
        (
            format!("{PICKUP}/status-request"),
            json!({ "recipient_did": alice.did }),
        ),
        (
            format!("{PICKUP}/live-delivery-change"),
            json!({ "live_delivery": false }),
        ),
        (
            format!("{PICKUP}/delivery-request"),
            json!({ "recipient_did": alice.did, "limit": 10 }),
        ),
    ];
    for (typ, body) in requests {
        let status = post(&env, &alice, &to_mediator(&env, &alice, &typ, body)).await;
        assert!(status < 500, "{typ} answered {status}");
    }

    let text = logs.text();
    let hash = did_hash(&alice.did);
    // The key the mediator installed when it started, in this process.
    let pseudonym = log_pseudonym::of_did(&alice.did).to_string();
    for line in [
        "ping received",
        "Discover Features query received from",
        "pickup.delivery_request",
    ] {
        assert!(
            text.lines()
                .any(|l| l.contains(line) && l.contains(&pseudonym)),
            "expected a `{line}` line naming the sender's pseudonym:\n{text}"
        );
    }
    // A client re-asserting live delivery is DEBUG: not in an INFO log. So
    // is the status request, which clients poll every ~30 s.
    for quiet in ["pickup.live_delivery", "pickup.status_request"] {
        assert!(
            !text.contains(quiet),
            "`{quiet}` is logged at INFO:\n{text}"
        );
    }
    assert!(
        !text.contains(&alice.did),
        "a mediator log line carries the sender's raw DID:\n{text}"
    );
    assert!(
        !text.contains(&hash),
        "a mediator log line carries the sender's raw DID hash:\n{text}"
    );
}

/// Longer than anything the mediator repeats.
const LONG: usize = 20_000;

/// A long text whose second line would pass for a log line of its own.
fn long(name: &str) -> String {
    format!("{name}\nFORGED-{name}{}", "x".repeat(LONG))
}

async fn token(env: &TestEnvironment, user: &TestUser) -> String {
    env.tdk
        .authentication()
        .authenticate(user.did.clone(), env.mediator.did().to_string(), 3, None)
        .await
        .expect("authenticate")
        .access_token
}

async fn packed(env: &TestEnvironment, from: &TestUser, typ: &str, body: Value) -> String {
    let msg = to_mediator(env, from, typ, body);
    env.atm
        .pack_encrypted(&msg, env.mediator.did(), Some(&from.did), None)
        .await
        .expect("authcrypt")
        .0
}

/// A forward from `from` to `next` whose `delay_milli` is `delay`.
async fn packed_forward(
    env: &TestEnvironment,
    from: &TestUser,
    next: &TestUser,
    delay: Value,
) -> String {
    let forward = "https://didcomm.org/routing/2.0/forward";
    let mut msg = to_mediator(env, from, forward, json!({ "next": next.did }));
    msg.extra.insert("delay_milli".into(), delay);
    let mut msg = serde_json::to_value(&msg).unwrap();
    msg["attachments"] = json!([{ "id": "1", "data": { "json": {} } }]);
    let msg: Message = serde_json::from_value(msg).unwrap();
    env.atm
        .pack_encrypted(&msg, env.mediator.did(), Some(&from.did), None)
        .await
        .expect("authcrypt")
        .0
}

/// Authcrypt from `from` to the mediator around a JWS with these headers and
/// no valid signature.
async fn packed_jws(
    env: &TestEnvironment,
    from: &TestUser,
    protected: Value,
    header: Value,
) -> String {
    let b64 = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let msg = to_mediator(
        env,
        from,
        "https://didcomm.org/trust-ping/2.0/ping",
        json!({}),
    );
    let jws = json!({
        "payload": URL_SAFE_NO_PAD.encode(msg.to_json().unwrap()),
        "signatures": [{ "protected": b64(&protected), "header": header, "signature": "AA" }],
    });
    let did = env.mediator.did();
    let doc = env.tdk.did_resolver().resolve(did).await.unwrap().doc;
    let kid = doc.find_key_agreement(None).first().unwrap().to_string();
    let (_, public) = doc
        .get_verification_method(&kid)
        .unwrap()
        .decode_public_key()
        .unwrap();
    let public = PublicKeyAgreement::from_raw_bytes(Curve::X25519, &public).unwrap();
    let secret = from
        .secrets
        .iter()
        .find(|s| s.id.ends_with("#key-2"))
        .unwrap();
    let private =
        PrivateKeyAgreement::from_raw_bytes(Curve::X25519, secret.get_private_bytes()).unwrap();
    encrypt::authcrypt(
        jws.to_string().as_bytes(),
        &secret.id,
        &private,
        &[(&kid, &public)],
    )
    .unwrap()
}

/// Whatever part of a message the mediator repeats, the log line stays one
/// line of a bounded length, and so does what the client is told, over HTTP and
/// over a websocket.
#[tokio::test]
async fn what_a_client_sent_is_repeated_on_one_bounded_line() {
    let logs = capture();
    let env = TestEnvironment::new(TestMediator::spawn().await.expect("spawn mediator"))
        .await
        .expect("environment");
    let alice = env.add_user("log-bounds-alice").await.unwrap();
    let bob = env.add_user("log-bounds-bob").await.unwrap();
    let access = token(&env, &alice).await;
    let uri = env.mediator.ws_endpoint().as_str().parse().unwrap();
    let request =
        ClientRequestBuilder::new(uri).with_header("Authorization", format!("Bearer {access}"));
    let (mut ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .expect("websocket");

    let signer = |kid: &str| json!({ "alg": "EdDSA", "kid": kid });
    let own_kid = format!("{}#key-1", alice.did);
    let pickup = |what: &str| format!("{PICKUP}/{what}");
    // What is sent, to which endpoint, and whether the log quotes it.
    let cases = [
        (
            "type",
            "inbound",
            packed(&env, &alice, &long("type"), json!({})).await,
            true,
        ),
        (
            "body",
            "inbound",
            packed(
                &env,
                &alice,
                &pickup("live-delivery-change"),
                json!({ "live_delivery": long("body") }),
            )
            .await,
            true,
        ),
        (
            "ids",
            "inbound",
            packed(
                &env,
                &alice,
                &pickup("messages-received"),
                json!({ "message_id_list": long("ids") }),
            )
            .await,
            true,
        ),
        (
            "limit",
            "inbound",
            packed(
                &env,
                &alice,
                &pickup("delivery-request"),
                json!({ "recipient_did": alice.did, "limit": long("limit") }),
            )
            .await,
            true,
        ),
        (
            "task",
            "inbound",
            packed(&env, &alice, ENVELOPE_TYPE, json!(long("task"))).await,
            true,
        ),
        (
            "status-did",
            "inbound",
            packed(
                &env,
                &alice,
                &pickup("status-request"),
                json!({ "recipient_did": format!("did:example:{}", long("status-did")) }),
            )
            .await,
            false,
        ),
        (
            "delivery-did",
            "inbound",
            packed(
                &env,
                &alice,
                &pickup("delivery-request"),
                json!({ "recipient_did": format!("did:example:{}", long("delivery-did")), "limit": 1 }),
            )
            .await,
            false,
        ),
        (
            "alg",
            "inbound",
            packed_jws(
                &env,
                &alice,
                json!({ "alg": long("alg"), "kid": own_kid }),
                json!({}),
            )
            .await,
            true,
        ),
        (
            "kid",
            "inbound",
            packed_jws(
                &env,
                &alice,
                json!({ "alg": "EdDSA" }),
                json!({ "kid": long("kid") }),
            )
            .await,
            true,
        ),
        (
            "signed-kid",
            "inbound",
            packed_jws(&env, &alice, signer(&long("signed-kid")), json!({})).await,
            true,
        ),
        (
            "delay",
            "inbound",
            packed_forward(&env, &alice, &bob, json!(long("delay"))).await,
            false,
        ),
        // Before the client has signed in.
        (
            "login-alg",
            "authenticate",
            packed_jws(
                &env,
                &alice,
                json!({ "alg": long("login-alg"), "kid": own_kid }),
                json!({}),
            )
            .await,
            true,
        ),
        (
            "login-kid",
            "authenticate",
            packed_jws(&env, &alice, signer(&long("login-kid")), json!({})).await,
            true,
        ),
        (
            "login-type",
            "authenticate",
            packed(&env, &alice, &long("login-type"), json!({})).await,
            true,
        ),
        (
            "login-body",
            "authenticate",
            packed(
                &env,
                &alice,
                "https://affinidi.com/atm/1.0/authenticate",
                json!(long("login-body")),
            )
            .await,
            true,
        ),
    ];

    let told_in_bounds = |name: &str, report: &Value| {
        let texts = std::iter::once(&report["comment"]).chain(
            report["args"]
                .as_array()
                .map(|a| a.iter())
                .unwrap_or_default(),
        );
        for text in texts {
            let text = text.as_str().unwrap_or_default();
            assert!(text.len() < 10_000, "{name}: {} bytes", text.len());
            assert!(!text.contains('\n'), "{name}: a line break in the answer");
        }
    };
    for (name, endpoint, message, logged) in cases {
        let response = reqwest::Client::new()
            .post(format!("{}{endpoint}", env.mediator.endpoint()))
            .bearer_auth(&access)
            .header("content-type", "application/json")
            .body(message.clone())
            .send()
            .await
            .expect("POST");
        assert!(!response.status().is_success(), "{name} is refused");
        let body: Value = response.json().await.expect("an error body");
        let report = body["message"].as_str().expect("a message");
        let report: Value = serde_json::from_str(report)
            .unwrap_or_else(|_| panic!("{name}: a problem report, got {body}"));
        told_in_bounds(name, &report);

        if endpoint == "inbound" {
            ws.send(tungstenite::Message::Text(message.into()))
                .await
                .unwrap();
            let report = loop {
                let frame = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
                    .await
                    .unwrap_or_else(|_| panic!("{name}: no answer over the websocket"))
                    .expect("socket open")
                    .expect("frame");
                if let tungstenite::Message::Text(text) = frame {
                    break env.atm.unpack(&text).await.expect("unpack").0;
                }
            };
            assert!(report.typ.ends_with("problem-report"), "{name}: {report:?}");
            told_in_bounds(name, &report.body);
        }

        let text = logs.text();
        assert_eq!(
            text.contains(&format!("FORGED-{name}")),
            logged,
            "{name}: quoted in the log"
        );
    }

    // A binary frame that is no message is dropped; the log says why, not what
    // was in it.
    let mut frame = vec![0xff];
    frame.extend(long("binary").into_bytes());
    ws.send(tungstenite::Message::Binary(frame.into()))
        .await
        .unwrap();
    let dropped = "Error processing binary message";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !logs.text().contains(dropped) {
        assert!(std::time::Instant::now() < deadline, "the frame is logged");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let text = logs.text();
    let line = text.lines().find(|l| l.contains(dropped)).unwrap();
    assert!(line.len() < 500, "a log line of {} bytes", line.len());
    assert!(!line.contains("bytes: ["), "the frame's bytes in the log");

    assert!(
        logs.text().contains("Forward delay_milli is not"),
        "the delay is refused for what it is"
    );

    // A request's own values: its path, its token and its origin.
    let header = URL_SAFE_NO_PAD.encode(json!({ "alg": long("token") }).to_string());
    let _ = reqwest::Client::new()
        .post(format!("{}{}", env.mediator.endpoint(), "p".repeat(LONG)))
        .send()
        .await;
    let _ = reqwest::Client::new()
        .post(format!("{}inbound", env.mediator.endpoint()))
        .bearer_auth(format!("{header}.e30.e30"))
        .send()
        .await;
    assert!(logs.text().contains("Decoding JWT failed"));
    let uri = env.mediator.ws_endpoint().as_str().parse().unwrap();
    let request = ClientRequestBuilder::new(uri)
        .with_header("Authorization", format!("Bearer {access}"))
        .with_header("Origin", format!("https://{}", "o".repeat(LONG)));
    let _ = tokio_tungstenite::connect_async(request).await;

    // An id that is not this client's is answered, and named in the log.
    let unknown = packed(
        &env,
        &alice,
        &pickup("messages-received"),
        json!({ "message_id_list": [long("unknown-id")] }),
    )
    .await;
    let status = reqwest::Client::new()
        .post(format!("{}inbound", env.mediator.endpoint()))
        .bearer_auth(&access)
        .header("content-type", "application/json")
        .body(unknown)
        .send()
        .await
        .expect("POST")
        .status();
    assert!(status.is_success(), "messages-received answered {status}");

    let text = logs.text();
    assert!(
        text.contains("Message unknown-id\\nFORGED-unknown-id"),
        "the id is logged, escaped"
    );
    for line in text.lines() {
        assert!(!line.starts_with("FORGED"), "a message added a log line");
        assert!(line.len() < 5_000, "a log line of {} bytes", line.len());
    }
}

/// Keeps the reports the forwarding processor asks it to pack.
struct Reports(Arc<Mutex<Vec<Value>>>);

#[async_trait::async_trait]
impl SystemMessagePacker for Reports {
    fn mediator_did(&self) -> &str {
        "did:example:mediator"
    }

    async fn pack(&self, plaintext: &Value, _to_did: &str) -> Result<String, String> {
        self.0.lock().unwrap().push(plaintext.clone());
        Ok("packed".into())
    }
}

/// An entry already in the queue may name an address with control characters
/// (from an earlier version, or another processor's mediator). It is not sent,
/// and neither the log nor the sender's report repeats those characters.
#[tokio::test]
async fn a_queued_address_with_line_breaks_stays_on_one_log_line() {
    let logs = capture();
    let store: Arc<dyn MediatorStore> = Arc::new(MemoryStore::new());
    // Port 1 on loopback refuses connections, should the entry be sent.
    let entry = |name: &str, expires_at| ForwardQueueEntry {
        stream_id: String::new(),
        message: "envelope".into(),
        to_did_hash: "to-hash".into(),
        from_did_hash: "from-hash".into(),
        from_did: "did:example:from".into(),
        to_did: "did:example:to".into(),
        endpoint_url: format!("http://127.0.0.1:1/{name}\nFORGED-{name}"),
        received_at_ms: u128::from(now()) * 1000,
        delay_milli: 0,
        expires_at,
        retry_count: 0,
        hop_count: 1,
        not_before_ms: 0,
    };
    for entry in [entry("sent", now() + 300), entry("expired", now() - 1)] {
        store.forward_queue_enqueue(&entry, 0).await.unwrap();
    }

    let reports = Arc::new(Mutex::new(Vec::new()));
    let config = ForwardingConfig {
        max_retries: 0,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
        ..Default::default()
    };
    let processor = ForwardingProcessor::new(config, store.clone())
        .expect("create processor")
        .with_system_packer(Arc::new(Reports(reports.clone())));
    let running = tokio::spawn(async move {
        let _ = processor.start().await;
    });
    let done = || logs.text().contains("FORWARD_EXPIRED") && !reports.lock().unwrap().is_empty();
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while !done() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both entries are finished with");
    running.abort();

    let text = logs.text();
    for name in ["sent", "expired"] {
        assert!(
            text.contains(&format!("127.0.0.1:1/{name}\\nFORGED-{name}")),
            "the address is logged, escaped:\n{text}"
        );
    }
    assert!(
        !text.lines().any(|l| l.starts_with("FORGED")),
        "an address added a log line:\n{text}"
    );

    let report = reports.lock().unwrap()[0].clone();
    assert_eq!(
        report["body"]["code"],
        "e.p.me.res.forwarding.endpoint-not-permitted"
    );
    assert_eq!(
        report["body"]["args"][1],
        "http://127.0.0.1:1/sent\\nFORGED-sent"
    );
    assert!(!report["body"]["comment"].as_str().unwrap().contains('\n'));
}
