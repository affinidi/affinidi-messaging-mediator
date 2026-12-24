//! `trust-task-discovery`: which Trust Task types this mediator serves, and,
//! in 0.5, the form of each one's VID-typed members (`vidForm`, see
//! [`vid_form`](super::vid_form)).
//!
//! The list is [`ServedTask::ALL`] and the newer versions served beside them
//! ([`NewerVersion::ALL`]), less any type the embedder withholds. 0.4 is still
//! answered for older clients; it cannot carry `vidForm`.

use super::{ServedTask, serialize_err, validate_tt_basic, vid_form};
use crate::SharedData;
use crate::common::config::DidPrivacyMode;
use crate::common::session::Session;
use crate::messages::protocols::trust_task_verify;
use crate::messages::protocols::trust_task_versions::NewerVersion;
use affinidi_messaging_mediator_common::errors::MediatorError;
use serde_json::Value;
use std::num::NonZeroU64;
use trust_tasks_rs::discovery::DiscoveryRegistry;
use trust_tasks_rs::specs::trust_task_discovery::{v0_4, v0_5};
use trust_tasks_rs::{SpecPolicy, TrustTask};
use uuid::Uuid;

/// The registry this mediator answers discovery from.
fn registry(state: &SharedData) -> DiscoveryRegistry {
    registry_for(
        state.config.security.did_privacy_mode,
        &state.config.withheld_task_types,
    )
}

fn registry_for(mode: DidPrivacyMode, withheld_types: &[String]) -> DiscoveryRegistry {
    let withheld = |uri: &str| withheld_types.iter().any(|t| t == uri);
    let mut registry = DiscoveryRegistry::new();
    let served = ServedTask::ALL
        .iter()
        .map(|&task| (task.type_uri(), task, task.spec_policy()))
        .chain(
            NewerVersion::ALL
                .iter()
                .map(|&newer| (newer.type_uri(), newer.base(), newer.spec_policy())),
        );
    for (uri, task, policy) in served {
        if withheld(&uri.to_string()) {
            continue;
        }
        registry.register(uri.clone());
        if let Some((max_age, skew)) = acceptance_window(task, policy) {
            registry = registry.with_acceptance_window_for(uri.clone(), max_age, skew);
        }
        if let Some(form) = vid_form::vid_form(task, mode) {
            registry = registry.with_vid_form_for(uri, form);
        }
    }
    registry
}

/// The acceptance window (`maxAgeSeconds`, `clockSkewSeconds`) this mediator
/// applies to `task`, sent under the version whose policy is `policy`
/// (VTI-TRN-047): the one `trust_task_verify` enforces, rounded down to whole
/// seconds so the advertised window is never the wider. `None` where no
/// maximum age is applied, which discovery states by saying nothing. `ping`
/// runs its own pipeline, which applies none.
///
/// Per entry, never response-level: only consequential types are held to a
/// window, and a response-level one would claim it for the rest too. An
/// entry's window cannot state the expiry horizon the mediator also honours,
/// so it says the maximum age applies to every document — narrower than the
/// one applied, as TRN-047 permits.
fn acceptance_window(task: ServedTask, policy: SpecPolicy) -> Option<(NonZeroU64, u64)> {
    if matches!(task, ServedTask::Ping) {
        return None;
    }
    let freshness = trust_task_verify::freshness_for(policy);
    let max_age = NonZeroU64::new(freshness.max_age?.as_secs())?;
    Some((max_age, freshness.skew.as_secs()))
}

/// Answer `trust-task-discovery/0.5`.
pub(super) fn consume_discovery_v0_5(
    typed: TrustTask<v0_5::Payload>,
    state: &SharedData,
    session: &Session,
    mediator_did: &str,
    now: std::time::SystemTime,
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
    now: std::time::SystemTime,
) -> Result<Value, MediatorError> {
    validate_tt_basic(&typed, session, mediator_did, now)?;
    let response = registry(state).respond_to_v0_4(&typed.payload);
    let doc = typed.respond_with(Uuid::new_v4().to_string(), response);
    serde_json::to_value(&doc).map_err(serialize_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each listed type's `acceptanceWindow`, by bare Type URI, as the wire
    /// states it; `None` for an entry with none.
    fn windows(response: &Value) -> Vec<(String, Option<Value>)> {
        response["supportedTypes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| match entry.as_str() {
                Some(uri) => (uri.to_string(), None),
                None => (
                    entry["type"].as_str().unwrap().to_string(),
                    entry.get("acceptanceWindow").cloned(),
                ),
            })
            .collect()
    }

    /// VTI-TRN-047: discovery states, per type, the window the mediator
    /// applies — never a wider one, and none where it applies none.
    #[test]
    fn discovery_advertises_the_acceptance_window_applied() {
        let registry = registry_for(DidPrivacyMode::Permissive, &[]);
        for response in [
            serde_json::to_value(registry.respond_to_v0_5(&v0_5::Payload::default())).unwrap(),
            serde_json::to_value(registry.respond_to_v0_4(&v0_4::Payload::default())).unwrap(),
        ] {
            assert!(
                response.get("acceptanceWindow").is_none(),
                "no response-level window: {response:#}"
            );
            let listed = windows(&response);
            let served = ServedTask::ALL
                .iter()
                .map(|&t| (t.type_uri(), t, t.spec_policy()))
                .chain(
                    NewerVersion::ALL
                        .iter()
                        .map(|&n| (n.type_uri(), n.base(), n.spec_policy())),
                );
            let mut bounded = 0;
            for (uri, task, policy) in served {
                let uri = uri.to_string();
                let (_, window) = listed
                    .iter()
                    .find(|(listed, _)| *listed == uri)
                    .unwrap_or_else(|| panic!("{uri} not listed"));
                let applied = trust_task_verify::freshness_for(policy);
                match (window, applied.max_age) {
                    (Some(w), Some(max_age)) => {
                        assert!(!matches!(task, ServedTask::Ping));
                        let advertised = w["maxAgeSeconds"].as_u64().unwrap();
                        let skew = w["clockSkewSeconds"].as_u64().unwrap();
                        assert!(advertised <= max_age.as_secs(), "{uri}");
                        assert!(skew <= applied.skew.as_secs(), "{uri}");
                        assert!(w.get("expiryHorizonSeconds").is_none(), "{uri}");
                        bounded += 1;
                    }
                    (None, None) => {}
                    (None, Some(_)) if matches!(task, ServedTask::Ping) => {}
                    (w, max_age) => panic!("{uri}: advertised {w:?}, applied {max_age:?}"),
                }
            }
            assert!(bounded > 0, "no consequential type advertised a window");
        }

        // A consequential task carries the mediator's 5-minute window.
        let update = ServedTask::AccountUpdate.type_uri().to_string();
        let response =
            serde_json::to_value(registry.respond_to_v0_5(&v0_5::Payload::default())).unwrap();
        let (_, window) = windows(&response)
            .into_iter()
            .find(|(uri, _)| *uri == update)
            .unwrap();
        let window = window.expect("account/update advertises its window");
        assert_eq!(window["maxAgeSeconds"], 300);
        assert_eq!(window["clockSkewSeconds"], 60);
    }

    /// A withheld type is not listed, so it carries no window either.
    #[test]
    fn a_withheld_type_carries_no_window() {
        let update = ServedTask::AccountUpdate.type_uri().to_string();
        let registry = registry_for(DidPrivacyMode::Permissive, std::slice::from_ref(&update));
        let response =
            serde_json::to_value(registry.respond_to_v0_5(&v0_5::Payload::default())).unwrap();
        assert!(windows(&response).iter().all(|(uri, _)| *uri != update));
    }
}
