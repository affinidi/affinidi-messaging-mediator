//! `trust-task-discovery`: which Trust Task types this mediator serves, and,
//! in 0.5, the form of each one's VID-typed members (`vidForm`, see
//! [`vid_form`](super::vid_form)).
//!
//! The list is [`ServedTask::ALL`] and the newer versions served beside them
//! ([`NewerVersion::ALL`]), less any type the embedder withholds. 0.4 is still
//! answered for older clients; it cannot carry `vidForm`.

use super::{ServedTask, serialize_err, validate_tt_basic, vid_form};
use crate::SharedData;
use crate::common::session::Session;
use crate::messages::protocols::trust_task_versions::NewerVersion;
use affinidi_messaging_mediator_common::errors::MediatorError;
use serde_json::Value;
use trust_tasks_rs::TrustTask;
use trust_tasks_rs::discovery::DiscoveryRegistry;
use trust_tasks_rs::specs::trust_task_discovery::{v0_4, v0_5};
use uuid::Uuid;

/// The registry this mediator answers discovery from.
fn registry(state: &SharedData) -> DiscoveryRegistry {
    let mode = state.config.security.did_privacy_mode;
    let withheld = |uri: &str| state.config.withheld_task_types.iter().any(|t| t == uri);
    let mut registry = DiscoveryRegistry::new();
    let served = ServedTask::ALL
        .iter()
        .map(|&task| (task.type_uri(), task))
        .chain(
            NewerVersion::ALL
                .iter()
                .map(|&newer| (newer.type_uri(), newer.base())),
        );
    for (uri, task) in served {
        if withheld(&uri.to_string()) {
            continue;
        }
        registry.register(uri.clone());
        if let Some(form) = vid_form::vid_form(task, mode) {
            registry = registry.with_vid_form_for(uri, form);
        }
    }
    registry
}

/// Answer `trust-task-discovery/0.5`.
pub(super) fn consume_discovery_v0_5(
    typed: TrustTask<v0_5::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let response = registry(state).respond_to_v0_5(&typed.payload);
    let doc = typed.respond_with(Uuid::new_v4().to_string(), response);
    serde_json::to_value(&doc).map_err(serialize_err)
}

/// Answer the superseded `trust-task-discovery/0.4`, which has no `vidForm`.
pub(super) fn consume_discovery_v0_4(
    typed: TrustTask<v0_4::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let response = registry(state).respond_to_v0_4(&typed.payload);
    let doc = typed.respond_with(Uuid::new_v4().to_string(), response);
    serde_json::to_value(&doc).map_err(serialize_err)
}
