# affinidi-messaging-test-mediator

[![Crates.io](https://img.shields.io/crates/v/affinidi-messaging-test-mediator.svg)](https://crates.io/crates/affinidi-messaging-test-mediator)
[![License](https://img.shields.io/badge/license-Apache--2.0-green.svg)](https://github.com/affinidi/affinidi-messaging-mediator/blob/main/LICENSE)

Embedded mediator fixture for integration tests against
[`affinidi-messaging-mediator`]. Spins up a fully-functional mediator
on `127.0.0.1:0` (ephemeral port) with a freshly-generated `did:peer`
identity, a random JWT signing key, and the caller's choice of
storage backend — `MemoryStore` by default, optional `FjallStore` for
on-disk persistence semantics.

> **Test fixture only.** The mediator it runs speaks plain HTTP (no TLS)
> and, as the `standalone` example configures it, admits any DID
> (allow-all ACL). Never expose it on a network anyone else can reach.

## Keys stay on their own side

As in production, private keys do **not** cross the client/mediator
boundary by default:

- the mediator's keys live only in the mediator's own resolver — the SDK
  in a [`TestEnvironment`] cannot decrypt what is addressed to the
  mediator;
- user keys from `TestEnvironment::add_user` or
  `TestMediatorHandle::add_user` live only client-side (the SDK's
  resolver, or `TestMediatorHandle::secrets_resolver()`) — the mediator
  cannot decrypt what is addressed to a user.

So an envelope that is wrapped wrongly, misrouted or encrypted to the
wrong party fails here as it would against a real mediator, instead of
unpacking anyway. A test that must act **as the mediator** (forging an
envelope the mediator would have signed, say) opts in:

```rust,no_run
use affinidi_messaging_test_mediator::{TestEnvironment, TestMediator};

async fn act_as_the_mediator() -> Result<(), Box<dyn std::error::Error>> {
    // The SDK's resolver also gets the mediator's keys:
    let env = TestEnvironment::spawn().await?.with_mediator_keys().await;

    // Or one resolver on both sides, as the fixture used to work:
    let mediator = TestMediator::builder().share_secrets(true).spawn().await?;
    Ok(())
}
```

All users of one `TestEnvironment` share its SDK client and resolver, so
Alice's profile can still decrypt Bob's mail. Use a separate environment
where a test needs recipients that cannot read each other's mail.

## Stopping

Dropping a `TestMediatorHandle` (or the `TestEnvironment` holding it)
cancels the mediator, so a test that fails part-way leaves nothing
running; with Fjall, the temp directory is removed once the server task
has ended. `shutdown()` followed by `join().await` also waits for the
drain.

## When to use

Anywhere you need an in-process mediator for tests:
- SDK round-trip tests that exercise the full DIDComm v2.1 pickup,
  routing, and trust-ping flows.
- Auth flow tests (challenge/response, JWT, WebSocket upgrade).
- Multi-mediator forwarding scenarios (run two test mediators in
  the same process and route a message through both).
- ACL coverage for the mediator's own access-list logic.

## Quick start

```sh
cargo add --dev affinidi-messaging-test-mediator
cargo add --dev tokio --features macros,rt-multi-thread
```

Use the same `major.minor` as the mediator you test against: the
mediator's crates are released together, under one version, and every
`0.x` minor is a breaking release.

```rust,no_run
use affinidi_messaging_test_mediator::TestMediator;

// In a test file, mark this `#[tokio::test]`.
async fn end_to_end_round_trip() {
    let mediator = TestMediator::spawn()
        .await
        .expect("test mediator spawn");

    let endpoint = mediator.endpoint();
    let did = mediator.did();
    // ... use SDK against `endpoint` and `did` ...

    mediator.shutdown();
    mediator.join().await.unwrap();
}
```

For the full e2e flow with an SDK client and named users, use
[`TestEnvironment`]:

```rust,no_run
use affinidi_messaging_test_mediator::TestEnvironment;

// In a test file, mark this `#[tokio::test]`.
async fn alice_sends_to_bob() {
    let env = TestEnvironment::spawn().await.unwrap();
    let alice = env.add_user("Alice").await.unwrap();
    let bob = env.add_user("Bob").await.unwrap();

    // Exercise the SDK against `env.atm`, `alice.profile`, `bob.profile` ...

    env.shutdown().await.unwrap();
}
```

## Local vs. remote routing

A common footgun for callers wiring up their own DIDs against the
test mediator: **the recipient's DIDComm service URI should be the
mediator's DID, not the mediator's HTTP URL**.

Routing 2.0 (`messagepickup/3.0` + `routing/2.0`) treats the
service URI as a logical pointer. When the mediator processes a
`forward` envelope it looks up the next-hop DID Document and asks:

- service URI matches *my own DID* → store locally, deliver via
  pickup or live stream;
- service URI is an HTTP(S)/WS(S) URL whose `(host, port)` matches
  the mediator's bind address (or any operator-declared
  `local_endpoints` alias) → also stored locally;
- service URI is an HTTP(S)/WS(S) URL pointing somewhere else →
  enqueue on `FORWARD_Q` and the forwarding processor relays to that
  remote mediator.

The bind-address match is a defensive measure (added in mediator
0.15.0) so a self-pointing URL doesn't loop through `FORWARD_Q`.
But hostname-fronted deployments (load balancers, public DNS)
still need an explicit alias declared via `MediatorBuilder::local_endpoints`
or the `[server.local_endpoints]` config — and using the mediator's
DID as the service URI sidesteps the whole question, which is why
the test-mediator helpers default to that shape.

**The right shape for a user DID:**

```text
did:peer:2.{recipient keys}.S{service entry pointing at <mediator's DID>}
```

The mediator's own DID Document then resolves the HTTP/WS endpoints
for the network round-trip — exactly one hop, locally delivered.

The fixture's helpers all follow this shape:

```rust,no_run
use affinidi_messaging_test_mediator::TestMediator;

async fn users() {
    // One-shot: spawn + pre-create users.
    let (mediator, users) = TestMediator::with_users(["alice", "bob"])
        .await
        .unwrap();
    let alice = &users[0]; // alice.did points at mediator.did() as its service

    // Or add users incrementally after spawn.
    let mediator = TestMediator::spawn().await.unwrap();
    let alice = mediator.add_user("alice").await.unwrap();
}
```

Both register the user as `LOCAL, ALLOW_ALL` on the mediator and
insert the user's secrets into the handle's client-side resolver
(`mediator.secrets_resolver()`), so callers can pack/unpack messages
without further wiring. The mediator itself never sees them (see
[Keys stay on their own side](#keys-stay-on-their-own-side)).

If you need to drive the mediator with externally-created DIDs, mint
them yourself with the mediator's DID as their DIDComm service URI
and call [`TestMediatorHandle::register_local_did`] to land the
account record:

```rust,no_run
use affinidi_messaging_test_mediator::TestMediatorHandle;

// `did` is your own DID, minted with `mediator.did()` as its service URI.
async fn register(mediator: &TestMediatorHandle, did: &str) {
    mediator.register_local_did(did).await.unwrap();
}
```

### Escape hatch: disable external forwarding

When a test legitimately wants to drive forwarding-shaped messages
through the mediator without the relay step (for example, when
exercising `routing/2.0/forward` in isolation), flip
[`TestMediatorBuilder::enable_external_forwarding`] to `false`.
Every `forward` then falls through to local delivery regardless of
what the next-hop DID Document says — useful as a stop-gap, but it
does not exercise the production forwarding path.

```rust,no_run
use affinidi_messaging_test_mediator::TestMediator;

async fn local_forwarding_only() {
    let mediator = TestMediator::builder()
        .enable_forwarding(true)
        .enable_external_forwarding(false)
        .spawn()
        .await
        .unwrap();
}
```

## Authenticating non-admin DIDs over WebSocket

The mediator's WebSocket handler refuses upgrades unless the
authenticated session has the `LOCAL` ACL bit set. By default, a DID
that authenticates fresh against the test mediator is auto-registered
with `global_acl_default` — which has `local = false` for the test
fixture. Tests that open a WS connection from a non-admin DID need to
register the DID at startup:

```rust,no_run
use affinidi_messaging_test_mediator::TestMediator;

async fn websocket_client(client_did: String) {
    let mediator = TestMediator::builder()
        .local_did(client_did.clone())
        .spawn()
        .await
        .expect("spawn");
}
```

Then the SDK's `profile_add(_, /* live_stream */ true)` flow completes
the JWT handshake and opens the WebSocket without hitting the 403.

For finer control over per-user ACLs, use
`TestMediatorHandle::add_user_with_acl` (see
"Simulating different ACL modes" below).

## Clients with a DID no host serves

The mediator resolves a client's DID to authenticate it (DIDComm or TSP) and
to unpack from or route to it. A `did:webvh`, `did:web` or `did:webs` on a test
domain has no host, so seed its document into the mediator's resolver: before
spawn with `TestMediatorBuilder::did_document`, or after (when the document
names the mediator's DID) with `TestMediatorHandle::seed_did_document`. A
seeded document is consulted before the method's stock resolvers; other DIDs
resolve as before. The client's own resolver (the SDK's) needs the document
too.

```rust,no_run
use affinidi_messaging_test_mediator::{DidDocument, TestMediator};

async fn webvh_client(did: String, document: DidDocument) {
    let mediator = TestMediator::builder().spawn().await.expect("spawn");
    mediator.seed_did_document(did.clone(), document).await;
    mediator.register_local_did(&did).await.expect("register");
}
```

For a resolver of the test's own, `TestMediatorBuilder::did_resolver_hook`
gets the mediator's `DIDCacheClient` before it is shared (to
`prepend_resolver`, say).

## Simulating different ACL modes

Production deployments configure the mediator with a few interrelated
ACL knobs:

- `mediator_acl_mode` — `ExplicitDeny` (denylist; default) or
  `ExplicitAllow` (allowlist).
- `global_acl_default` — the `MediatorACLSet` applied to any DID that
  authenticates without a pre-existing account.
- per-DID `MediatorACLSet` — overrides the global default for
  registered accounts.

The fixture exposes typed setters for all three. **Defaults match
`SecurityConfig::default`** so tests that don't touch these knobs are
unaffected; today's `ExplicitDeny` + `MediatorACLSet::default()` +
per-user `ALLOW_ALL` shape is preserved.

```rust,no_run
use affinidi_messaging_test_mediator::{
    AccessListModeType, TestMediator, acl,
};

async fn acl_modes() {
    // Allowlist deployment + strict global default. Non-registered DIDs
    // authenticate fine but every send/receive permission is denied until
    // an admin grants them.
    let mediator = TestMediator::builder()
        .acl_mode(AccessListModeType::ExplicitAllow)
        .global_acl_default(acl::deny_all())
        .spawn()
        .await
        .expect("spawn");

    // Mint alice with a custom per-DID ACL — typed presets cover the
    // common cases; build a `MediatorACLSet` directly for finer control.
    let alice = mediator
        .add_user_with_acl("alice", acl::allow_all())
        .await
        .expect("add alice");

    // Revoke mid-flow without going through the admin protocol — the
    // fixture-bypass path. Use this when you're testing client behavior
    // against a denied path, not the admin protocol itself.
    mediator
        .set_acl(&alice.did, acl::deny_all())
        .await
        .expect("set_acl");

    // Read back via the same bypass path.
    let observed = mediator
        .get_acl(&alice.did)
        .await
        .expect("get_acl")
        .expect("alice has ACL record");
    assert_eq!(observed.to_u64(), acl::deny_all().to_u64());
}
```

The `acl` module exports `allow_all()` and `deny_all()`
as typed equivalents of the production string presets. For
fine-grained ACLs, build a `MediatorACLSet` directly via
`MediatorACLSet::default()` plus the bit setters — both
[`MediatorACLSet`] and [`AccessListModeType`] are re-exported from
this crate so consumers don't need a direct dep on
`affinidi-messaging-mediator-common`.

Other security flags exposed on the builder for completeness:
`TestMediatorBuilder::local_direct_delivery`,
`TestMediatorBuilder::block_anonymous_outer_envelope`,
`TestMediatorBuilder::force_session_did_match`,
`TestMediatorBuilder::block_remote_admin_msgs`,
`TestMediatorBuilder::jwt_expiry`,
`TestMediatorBuilder::local_endpoints`.

## Administration tests

The mediator's admin DID is configured at startup via
`MediatorBuilder::admin_did`. By default the fixture mints an opaque
`did:key:z6Mk{uuid}` shape with no usable secrets — fine for tests that
don't authenticate as admin. To drive the `messaging/*` administration
Trust Tasks from a real SDK client, mint a usable admin identity and
attach it to the builder:

```rust,no_run
use affinidi_messaging_test_mediator::{TestEnvironment, TestMediator};
use affinidi_messaging_sdk::tasks::messaging::account;

async fn drive_the_admin_surface() {
    // Step 1 — mint admin DID + secrets. The same `AdminIdentity` value
    // can drive multiple test-mediator instances if needed.
    let admin = TestMediator::random_admin_identity().expect("admin identity");

    // Step 2 — pin the mediator to that admin.
    let mediator = TestMediator::builder()
        .admin_identity(admin.clone())
        .spawn()
        .await
        .expect("spawn");
    let env = TestEnvironment::new(mediator).await.expect("env new");

    // Step 3 — wire an SDK profile authenticated as that admin. The
    // admin's secrets are inserted into the SDK resolver here (so it can
    // sign auth challenges); they are NOT inserted into the mediator's
    // own server-side resolver.
    let admin_user = env.add_admin(admin).await.expect("add_admin");

    // Step 4 — drive the admin surface through the `messaging/account/update`
    // Trust Task. Accounts are addressed by hashed DID, exposed on
    // TestUser / TestMediatorUser as `did_hash()`.
    let alice = env.add_user("alice").await.expect("add alice");
    let acl: account::update::v0_2::MediatorAcl = account::update::v0_2::MediatorAcl::builder()
        .send_messages(Some(false))
        .receive_messages(Some(false))
        .try_into()
        .expect("MediatorAcl has no required member");
    env.atm
        .trust_tasks()
        .account_update(&admin_user.profile, Some(alice.did_hash()), None, Some(acl), None)
        .await
        .expect("admin account_update");

    // Step 5 — verify via the fixture-bypass read path. Independent
    // verification of a write that went through the Trust Task.
    let observed = env
        .mediator
        .get_acl(&alice.did)
        .await
        .expect("get_acl")
        .expect("alice has ACL record");
    assert!(!observed.get_send_messages().0);
    assert!(!observed.get_receive_messages().0);
}
```

**Secrets ownership.** `AdminIdentity::secrets` stays with the caller.
`TestEnvironment::add_admin` inserts them into the SDK's
secrets resolver so the SDK can sign on the admin's behalf. The
mediator's own server-side secrets resolver is **not** touched — that
resolver holds the mediator's operating keys, not its admin's. The
admin authenticates via DID resolution + signature verification of
the HTTP-auth challenge, so the private key never crosses the fixture
boundary.

## Crypto provider

The fixture installs rustls' `aws_lc_rs` `CryptoProvider` as the
process-wide default during `spawn`. This avoids the dual-provider
panic that bites consumers who depend on both this crate (built
against `aws_lc_rs`) and another crate that activates the
`rust_crypto` rustls provider. The install is idempotent — call
[`install_default_crypto_provider`] yourself if you need it before
the first `spawn`.

If your test crate transitively pulls in conflicting providers, run
`cargo tree -e features` and pin to `aws_lc_rs` everywhere — the
mediator (and therefore this fixture) is not built or tested against
`rust_crypto`.

## Storage backends

`MemoryStore` is the default — fastest, no I/O, automatic cleanup.
Pass a custom store via [`TestMediatorBuilder::store`] for tests
that need different semantics:

- **Fjall** (on-disk LSM) — compile with the `fjall-backend` feature
  and call [`TestMediatorBuilder::fjall_backend`]. The fixture
  manages a temp directory whose lifetime is tied to the handle, so
  no partition files leak.
- **Redis** — supply an `Arc<RedisStore>` via `store(...)`. Useful
  for tests that exercise multi-mediator coordination, but requires
  a reachable Redis instance.

## Feature flags and what CI runs

`default = []`, so the optional features have to be asked for
explicitly — and a plain `cargo test` silently compiles their tests
*out* rather than failing:

| Feature | Enables |
|---|---|
| `fjall-backend` | `FjallStore` + the tests gated on it |
| `tsp` | mediator TSP support, `atm.tsp()`, and every `#[cfg(feature = "tsp")]` test (TSP delivery, auth, websocket, pickup, federation, cross-mediator routing, capability discovery) |
| `didcomm-v1` | mediator DIDComm v1 (Aries RFC 0019) support and its tests: forward ingress, coordinate-mediation and message pickup |
| `redis-backend` | `RedisStore`, for the cross-instance tests and the size sweep against a real Redis named by `REDIS_URL` |

To run everything locally:

```sh
cargo test -p affinidi-messaging-test-mediator --features tsp,fjall-backend,didcomm-v1 --tests
```

CI covers each axis as a separate job in `.github/workflows/ci.yml` —
`test-mediator (fjall)`, `(tsp)` and `(didcomm-v1)`, beside the
workspace `cargo test` that runs the default (memory) build. The `tsp` job was
added after the feature spent a long time uncovered: because `tsp`
isn't default, a fully green CI run had been saying nothing at all
about the TSP transport. If you add a test behind a new feature gate,
add the matching job too, or it will not run.

Note that no part of the default suite requires Redis. The opt-in
message-size sweep can also run on Redis:

```sh
cargo test -p affinidi-messaging-test-mediator --features tsp,fjall-backend \
    --test e2e -- size_sweep:: --ignored --nocapture
# with Redis too (a server with at least 8 databases):
REDIS_URL=redis://127.0.0.1:6379 cargo test -p affinidi-messaging-test-mediator \
    --features tsp,fjall-backend,redis-backend --test e2e -- size_sweep:: --ignored --nocapture
```

### Layout of the suite

The end-to-end tests are one binary, `tests/e2e/main.rs`, with a module
per area (each was its own binary, each linking the whole mediator, SDK
and TDK). Select an area with a name filter:

```sh
cargo test -p affinidi-messaging-test-mediator --test e2e -- mux_send:: tsp_mux::
```

Shared helpers (`now`, `basic_message`, `store_grant`, `inbox_len`,
`token_and_ws_uri`, `poll_until`, `await_streaming`, `redis_store`) live
in `tests/common`. Wait for an observable condition with `poll_until` or
`await_monitor_event` rather than a fixed sleep. Tests run in parallel
in one process, so each Redis test keeps a logical database of its own.
Only tests that need a process to themselves stay separate binaries:
`metrics_endpoint` and `mux_metrics` (the Prometheus recorder is
process-wide) and `config_reload` (the recorded configuration path is).

## Cross-workspace consumption

This workspace takes every TDK crate (`affinidi-messaging-sdk`,
`affinidi-tdk`, `affinidi-messaging-didcomm`, …) from crates.io and carries no
`[patch.crates-io]` table, so a consumer that also uses those crates from
crates.io gets one copy of each and needs no patches. If you pin the TDK by
git or path instead, patch it consistently for every `affinidi-*` crate in
your dependency closure, or the type graph splits into two copies.

## License

[Apache-2.0](https://github.com/affinidi/affinidi-messaging-mediator/blob/main/LICENSE)

[`affinidi-messaging-mediator`]: https://crates.io/crates/affinidi-messaging-mediator
[`TestMediatorBuilder::store`]: https://docs.rs/affinidi-messaging-test-mediator/latest/affinidi_messaging_test_mediator/struct.TestMediatorBuilder.html#method.store
[`TestMediatorBuilder::fjall_backend`]: https://docs.rs/affinidi-messaging-test-mediator/latest/affinidi_messaging_test_mediator/struct.TestMediatorBuilder.html#method.fjall_backend
[`TestMediatorBuilder::enable_external_forwarding`]: https://docs.rs/affinidi-messaging-test-mediator/latest/affinidi_messaging_test_mediator/struct.TestMediatorBuilder.html#method.enable_external_forwarding
[`TestMediatorHandle::register_local_did`]: https://docs.rs/affinidi-messaging-test-mediator/latest/affinidi_messaging_test_mediator/struct.TestMediatorHandle.html#method.register_local_did
[`TestEnvironment`]: https://docs.rs/affinidi-messaging-test-mediator/latest/affinidi_messaging_test_mediator/struct.TestEnvironment.html
[`install_default_crypto_provider`]: https://docs.rs/affinidi-messaging-test-mediator/latest/affinidi_messaging_test_mediator/fn.install_default_crypto_provider.html
