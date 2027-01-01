//! What a client sent is repeated on one line, up to a fixed length, in the
//! log and in the answer.
//!
//! Installs a process-wide subscriber that captures the mediator's log lines,
//! so this binary keeps a process of its own.

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use affinidi_crypto::jose::{Curve, PrivateKeyAgreement, PublicKeyAgreement};
use affinidi_did_common::document::DocumentExt;
use affinidi_messaging_didcomm::jwe::encrypt;
use affinidi_messaging_didcomm::message::Message;
use affinidi_messaging_mediator_common::tasks::forwarding::relay_ack::{
    RELAY_ACK_SUBPROTOCOL, RelayAck,
};
use affinidi_messaging_sdk::protocols::trust_tasks::ENVELOPE_TYPE;
use affinidi_messaging_test_mediator::{TestEnvironment, TestMediator, TestUser, acl};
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
    authcrypt_raw(env, from, jws.to_string().as_bytes()).await
}

/// `payload` in authcrypt from `from` to the mediator, sent as it is.
async fn authcrypt_raw(env: &TestEnvironment, from: &TestUser, payload: &[u8]) -> String {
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
    encrypt::authcrypt(payload, &secret.id, &private, &[(&kid, &public)]).unwrap()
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
    // What is sent, to which endpoint, and whether the log is known to
    // quote it.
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

        if logged {
            let text = logs.text();
            assert!(
                text.contains(&format!("FORGED-{name}")),
                "{name}: quoted in the log"
            );
        }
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

/// A refused relay frame is logged on one bounded line too, whatever it names
/// as its sender.
#[tokio::test]
async fn a_refused_relay_frame_is_logged_on_one_bounded_line() {
    let logs = capture();
    let mediator = TestMediator::builder()
        .enable_forwarding(true)
        .enable_external_forwarding(true)
        .global_acl_default(acl::allow_all())
        .enable_inter_mediator_relay(true)
        .spawn()
        .await
        .expect("spawn relay mediator");
    let env = TestEnvironment::new(mediator).await.expect("environment");
    let alice = env.add_user("log-bounds-relay").await.unwrap();

    let forward = "https://didcomm.org/routing/2.0/forward";
    let mut msg = to_mediator(&env, &alice, forward, json!({ "next": alice.did }));
    msg.from = Some(format!("{}{}", long("relay-from"), "x".repeat(30_000)));
    let frame = authcrypt_raw(&env, &alice, msg.to_json().unwrap().as_slice()).await;

    let uri = env.mediator.ws_endpoint().as_str().parse().unwrap();
    let request = ClientRequestBuilder::new(uri).with_sub_protocol(RELAY_ACK_SUBPROTOCOL);
    let (mut ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .expect("relay websocket");
    ws.send(tungstenite::Message::Text(frame.into()))
        .await
        .unwrap();
    let ack = loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(10), ws.next())
            .await
            .expect("an ack")
            .expect("socket open")
            .expect("frame");
        if let tungstenite::Message::Text(text) = frame
            && let Ok(ack) = serde_json::from_str::<RelayAck>(&text)
        {
            break ack;
        }
    };
    assert!(!ack.ok, "{ack:?}");

    let text = logs.text();
    let line = text
        .lines()
        .find(|l| l.contains("Relay frame refused: "))
        .expect("the refusal is logged");
    assert!(
        line.contains("FORGED-relay-from"),
        "it names the sender: {line}"
    );
    for line in text.lines() {
        assert!(!line.starts_with("FORGED"), "a message added a log line");
        assert!(line.len() < 5_000, "a log line of {} bytes", line.len());
    }
}
