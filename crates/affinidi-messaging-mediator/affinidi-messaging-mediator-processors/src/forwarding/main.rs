//! # Standalone Forwarding Processor — Redis-only
//!
//! Reads messages from the `FORWARD_Q` Redis stream and delivers them to
//! remote mediators. Designed for horizontal scaling: deploy multiple
//! instances on different hosts, all pointed at the same Redis. They
//! coordinate through the consumer group (`XREADGROUP` / `XACK` /
//! `XAUTOCLAIM`), so each message is delivered **at least once**: an entry
//! whose processor stopped or stalled before acknowledging it is taken over
//! and sent again by another.
//!
//! This process cannot pack the problem reports `report_errors` promises
//! (they need the mediator's keys), so it refuses to start with
//! `report_errors = true`. It stops on SIGINT or SIGTERM; anything it had
//! claimed but not finished is taken over by another processor.
//!
//! Only meaningful for Redis-backed mediator deployments. If the mediator
//! is using `memory-backend` or `fjall-backend`, run the in-process
//! forwarding loop instead — those backends are single-process by design
//! and there is no second host for this binary to coordinate with.
//!
//! Implementation: this binary reuses the trait-based code path. It
//! constructs the same [`RedisStore`] the mediator uses, wraps it in
//! `Arc<dyn MediatorStore>`, and feeds it to
//! [`ForwardingProcessor`] from `mediator-common`. Both this binary
//! and the in-process mediator forwarding loop run identical code.
//!
//! [`RedisStore`]: affinidi_messaging_mediator_common::store::redis::RedisStore
//! [`ForwardingProcessor`]: affinidi_messaging_mediator_common::tasks::forwarding::ForwardingProcessor

use affinidi_messaging_mediator_common::{
    database::DatabaseHandler,
    errors::ProcessorError,
    store::{prelude::*, redis::RedisStore},
    tasks::forwarding::ForwardingProcessor,
};
use clap::Parser;
use config::Config;
use std::sync::Arc;
use tracing::{error, info, warn};
use tracing_subscriber::filter;

mod config;

/// Affinidi Messaging Forwarding Processor
/// Reads messages from FORWARD_Q and delivers them to remote mediators
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[arg(short, long, default_value = "conf/forwarding.toml")]
    config_file: String,
}

#[tokio::main]
async fn main() -> Result<(), ProcessorError> {
    let args = Args::parse();

    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter::EnvFilter::from_default_env())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("Logging failed, exiting...");

    let config = _read_config(&args.config_file)?;
    affinidi_messaging_mediator_processors::check_standalone_forwarding(
        &config.processors.forwarding,
    )
    .map_err(|err| {
        error!("{err}");
        ProcessorError::ForwardingError(err)
    })?;
    info!("Configuration loaded successfully");

    info!("Connecting to database...");
    let handler = DatabaseHandler::new(&config.database)
        .await
        .map_err(|err| {
            error!("Error opening database: {}", err);
            ProcessorError::ForwardingError(format!("Error opening database. Reason: {err}"))
        })?;

    // Same RedisStore the mediator uses — sane circuit breaker
    // defaults; the standalone binary doesn't surface its state via
    // `/readyz` so the values just need to be sensible.
    let store: Arc<dyn MediatorStore> = Arc::new(RedisStore::new(
        handler,
        config.database.circuit_breaker_threshold,
        config.database.circuit_breaker_recovery_secs,
        config.database.functions_file.clone(),
    ));

    // The same DID pseudonyms in this process's logs as in the mediator's:
    // the key lives in the shared store.
    match affinidi_messaging_mediator_common::log_pseudonym::install_from_store(store.as_ref())
        .await
    {
        (affinidi_messaging_mediator_common::log_pseudonym::KeySource::ProcessOnly, why) => warn!(
            "could not read the log pseudonym key ({}); DID pseudonyms in this \
             process's logs will not match the mediator's",
            why.unwrap_or_default()
        ),
        _ => info!("DIDs in logs are keyed pseudonyms"),
    }

    let processor =
        ForwardingProcessor::new(config.processors.forwarding, store).map_err(|err| {
            error!("Error initialising forwarding processor: {err}");
            ProcessorError::ForwardingError(format!(
                "Failed to initialise forwarding processor: {err}"
            ))
        })?;

    tokio::select! {
        result = processor.start() => {
            if let Err(err) = result {
                error!("Forwarding processor exited with error: {err}");
                return Err(ProcessorError::ForwardingError(format!(
                    "Forwarding processor exited with error: {err}"
                )));
            }
        }
        _ = affinidi_messaging_mediator_processors::shutdown_signal() => {
            info!("Shutdown signal received; stopping the forwarding processor");
        }
    }

    Ok(())
}

fn _read_config(file: &str) -> Result<Config, ProcessorError> {
    let mut config: Config =
        affinidi_messaging_mediator_processors::load_toml(file).map_err(|err| {
            error!("{err}");
            ProcessorError::ForwardingError(err)
        })?;

    // `functions_file` is written in the config file, so it resolves against
    // that file's directory, with the legacy working-directory fallback —
    // the same rule the mediator applies (Keyring VTI-07). Logging is already
    // up by the time this runs, so the deprecation warning is seen.
    if let Some(raw) = config.database.functions_file.clone() {
        use affinidi_messaging_mediator_common::config_path::{
            PathSource, resolve_config_relative,
        };
        let resolved = resolve_config_relative(std::path::Path::new(file), &raw);
        if resolved.source == PathSource::WorkingDir {
            tracing::warn!(
                path = %raw,
                config_file = file,
                "resolved `functions_file` against the working directory because it is \
                 not beside the config file; this fallback is deprecated"
            );
        }
        config.database.functions_file = Some(resolved.path.to_string_lossy().into_owned());
    }
    Ok(config)
}
