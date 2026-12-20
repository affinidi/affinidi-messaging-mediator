//! Shared types and runtime infrastructure for the mediator.
//!
//! ## Feature layout
//!
//! - **types** (always built) — protocol-vocabulary types (ACL bits,
//!   problem-report shape, message envelopes, account records),
//!   re-exported from `affinidi-messaging-mediator-types`. Client-side
//!   consumers should depend on that crate directly.
//! - **`server`** (default) — full server-side stack: error wrappers
//!   tied to axum, the `MediatorStore` trait, secrets backends,
//!   circuit breaker, forwarding processor, time helpers. Pulls
//!   axum, redis, reqwest, tokio-tungstenite, aes-gcm/argon2/zeroize,
//!   metrics, etc. Required by the mediator binary and the
//!   mediator-setup wizard.
//! - **`redis-backend`** — implies `server`, plus the RedisStore impl.
//! - **`secrets-{keyring,aws,gcp,azure,vault,k8s}`** — each implies `server`
//!   and pulls in the matching cloud SDK or client.
//! - **`test-clock`** — test-only: `types::clock::TestClock`, a manually
//!   advanced clock, plus loopback access in `affinidi-net-guard`.
//!
//! Client crates (the SDK, third-party tooling) should depend on
//! `affinidi-messaging-mediator-types` rather than this crate.
#![cfg_attr(docsrs, feature(doc_cfg))]

/// The protocol types, from `affinidi-messaging-mediator-types`. Re-exported
/// here so `affinidi_messaging_mediator_common::types::*` paths keep working.
pub use affinidi_messaging_mediator_types as types;

/// `did:webvh` → `did:web` document rewriting. Pure (`serde_json` only),
/// always built: shared by the mediator runtime (serving `did.json`) and
/// the `mediator-setup` wizard (writing the `did-web.json` artefact).
pub mod did_web;

pub mod error_codes;

/// Whether this build has the test-only `test-clock` feature, which relaxes the
/// forwarding egress guard to admit loopback and plaintext next hops. The
/// `mediator` binary refuses to build in release mode, and to start in any
/// build, when it is set.
pub const TEST_CLOCK: bool = cfg!(feature = "test-clock");

/// The account a DID names, and its hash. Every place the mediator keys
/// storage, sessions or access control by a DID goes through it, so a did:scid
/// identity is one account whether or not the DID URL it presents carries a
/// `src` locator. Lives in `affinidi-messaging-mediator-config` (whose
/// validation needs it); re-exported so these paths keep working.
pub use affinidi_messaging_mediator_config::did_identity;

/// `aws_parameter_store://` target parsing. Pure (no AWS SDK), always
/// built: shared by the mediator runtime (reading `mediator_did` from a
/// parameter) and the `mediator-setup` wizard (publishing the minted DID
/// to one), so the string one writes is the string the other reads.
pub mod parameter_store;

/// `s3://` target parsing. Pure (no AWS SDK), always built: shared by the
/// mediator runtime (reading its self-hosted `did.jsonl` log from an S3
/// object) and the `mediator-setup` wizard (publishing the minted log to
/// one), so the string one writes is the string the other reads.
pub mod s3_target;

/// Resolving a relative path written in a configuration file against that
/// file's directory. Pure (`std` only), always built: shared by the mediator
/// runtime and its processors, which load configuration separately, so one
/// rule governs every path any of them reads.
pub mod config_path;

/// Hiding the credentials in a URL before it is printed: shared by the config
/// structs' `Debug`, the storage startup errors and the `config/show` Trust
/// Task, so they all hide the same part. Lives in
/// `affinidi-messaging-mediator-config` (whose schema `Debug` impls need it);
/// re-exported so these paths keep working.
pub use affinidi_messaging_mediator_config::redact;

#[cfg(feature = "server")]
pub mod circuit_breaker;
/// Database wiring: the lean `DatabaseConfig` serde struct is always
/// available under `server` (the mediator's main config parses it
/// regardless of which storage backend is selected). The
/// `DatabaseHandler` and its redis-specific helpers are gated inside
/// the module on `redis-backend`.
#[cfg(feature = "server")]
pub mod database;
#[cfg(feature = "server")]
/// [`MediatorError`](errors::MediatorError), the error every store and
/// handler returns, and its HTTP rendering.
pub mod errors;
/// Keyed pseudonyms for DIDs in log output (`HMAC-SHA256(log key,
/// did_hash)`, truncated): every log line that names a DID goes through it.
#[cfg(feature = "server")]
pub mod log_pseudonym;
#[cfg(feature = "server")]
pub mod secrets;
#[cfg(feature = "server")]
pub mod store;
#[cfg(feature = "server")]
pub mod tasks;
#[cfg(feature = "server")]
pub mod time;

#[cfg(feature = "server")]
pub use secrets::backends::{PASSPHRASE_ENV, PASSPHRASE_FILE_ENV};
#[cfg(feature = "server")]
pub use secrets::well_known::OPERATING_SECRETS;
#[cfg(feature = "server")]
pub use secrets::{
    ADMIN_CREDENTIAL, AdminCredential, BOOTSTRAP_EPHEMERAL_SEED_PREFIX, BOOTSTRAP_SEED_INDEX,
    BootstrapSeedIndex, BootstrapSeedIndexEntry, JWT_SECRET, MediatorSecrets,
    OPERATING_DID_DOCUMENT, OPERATING_KEY_AGREEMENT, OPERATING_SIGNING, PROBE_SENTINEL_PREFIX,
    VTA_LAST_KNOWN_BUNDLE, VtaCacheRead, VtaCachedBundle,
};
