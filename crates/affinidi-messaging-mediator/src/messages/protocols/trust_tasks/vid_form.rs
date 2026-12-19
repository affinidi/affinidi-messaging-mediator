//! The form of the VID-typed members of the Trust Tasks this mediator serves:
//! a DID hash or a DID, as `security.did_privacy_mode` says
//! (`crate::did_privacy`), and as discovery states per task (`vidForm`).
//!
//! Only the account, ACL and access-list tasks change form with the mode:
//! every value they carry names an account or an access-list entry, and in
//! permissive mode each of those holds its DID. The message, queue and
//! monitor tasks also name peers that have no account here, whose DIDs the
//! mediator never holds, so they carry hashes in both modes and discovery
//! says `sha256` for them.
//!
//! The handlers work on hashes in both modes. In permissive mode [`inbound`]
//! checks that each VID member of a request is a DID and replaces it with its
//! hash before the handler runs; [`outbound`] puts the DIDs back into the
//! response before it is signed, and records the DIDs of the accounts and
//! entries the task added. In strict mode [`inbound`] refuses a DID and
//! nothing else changes.

use super::ServedTask;
use crate::SharedData;
use crate::common::config::DidPrivacyMode;
use affinidi_messaging_mediator_common::{did_identity, errors::MediatorError};
use serde_json::Value;
use std::collections::HashMap;
use trust_tasks_rs::discovery::VidForm;

/// Where a task's VID members are: dotted paths, `[]` for each item of an
/// array.
pub(super) struct VidPaths {
    /// In the request payload.
    request: &'static [&'static str],
    /// In the response payload.
    response: &'static [&'static str],
    /// The response members naming what the task created: their DIDs are
    /// recorded once the task has succeeded.
    created: &'static [&'static str],
}

/// The VID members of a task whose form follows the mode, or `None` for a
/// task that has none or keeps hashes in both modes (see [`vid_form`]). A
/// newer version of a task is handled in its 0.1 form, where the paths are
/// the same.
pub(super) fn paths(task: ServedTask) -> Option<VidPaths> {
    let (request, response, created): (&[&str], &[&str], &[&str]) = match task {
        ServedTask::AccountGet | ServedTask::AccountUpdate => (&["did"], &["account.did"], &[]),
        ServedTask::AccountAdd => (&["did"], &["account.did"], &["account.did"]),
        ServedTask::AccountList => (&[], &["accounts[].did"], &[]),
        ServedTask::AccountRemove => (&["did"], &["did"], &[]),
        ServedTask::AclGet => (&["dids[]"], &["entries[].did", "unknown[]"], &[]),
        ServedTask::AccessListUpdate => (
            &["did", "add[]", "remove[]"],
            &["did", "added[]", "removed[]"],
            &["added[]"],
        ),
        ServedTask::AccessListList => (&["did", "entries[]"], &["did", "entries[]"], &[]),
        _ => return None,
    };
    Some(VidPaths {
        request,
        response,
        created,
    })
}

/// The `vidForm` discovery states for `task` in `mode`, or `None` for a task
/// without VID members that admit both forms.
pub(super) fn vid_form(task: ServedTask, mode: DidPrivacyMode) -> Option<VidForm> {
    if paths(task).is_some() {
        return Some(match mode {
            DidPrivacyMode::Strict => VidForm::Sha256,
            DidPrivacyMode::Permissive => VidForm::Vid,
        });
    }
    // These name peers with no account here as well: hashes in both modes.
    matches!(
        task,
        ServedTask::MessageList
            | ServedTask::MessageGet
            | ServedTask::MessageDelete
            | ServedTask::QueueList
            | ServedTask::QueueStatus
            | ServedTask::QueuePurge
            | ServedTask::MonitorSubscribe
            | ServedTask::MonitorSubscribeV0_2
            | ServedTask::MonitorSubscribeV0_3
    )
    .then_some(VidForm::Sha256)
}

/// The DIDs a permissive request named, by hash.
pub(super) type Named = HashMap<String, String>;

/// Check the form of each VID member of a request, and in permissive mode
/// replace each DID with its hash, returning `hash → DID`. Run after the
/// request's proof was checked, on the payload the handler reads.
///
/// The error is the detail of a `malformedRequest` refusal.
pub(super) fn inbound(
    mode: DidPrivacyMode,
    task: ServedTask,
    payload: &mut Value,
) -> Result<Named, String> {
    let mut named = Named::new();
    let Some(paths) = paths(task) else {
        return Ok(named);
    };
    for path in paths.request {
        let mut refused = None;
        for_each_string(payload, path, &mut |value| {
            if refused.is_some() {
                return;
            }
            let is_did = value.starts_with("did:");
            match mode {
                DidPrivacyMode::Strict if is_did => {
                    refused = Some(format!(
                        "`{path}` carries a DID, but this mediator carries DID hashes \
                         (vidForm \"sha256\"): send the lowercase-hex SHA-256 of the DID"
                    ));
                }
                DidPrivacyMode::Strict => {}
                DidPrivacyMode::Permissive if !is_did => {
                    refused = Some(format!(
                        "`{path}` carries {value:?}, but this mediator carries DIDs \
                         (vidForm \"vid\"): send the DID"
                    ));
                }
                DidPrivacyMode::Permissive => {
                    let did = did_identity::account_did(value).into_owned();
                    let hash = did_identity::did_hash(&did);
                    *value = hash.clone();
                    named.insert(hash, did);
                }
            }
        });
        if let Some(refused) = refused {
            return Err(refused);
        }
    }
    Ok(named)
}

/// In permissive mode, record the DIDs of what a task created and put the DID
/// back in every VID member of its response document. Strict mode returns the
/// response as it is.
///
/// A hash with no DID record is left as it is and logged as an error: every
/// account and entry a permissive mediator holds was recorded when it was
/// created, as a mode change removes everything kept before it.
pub(super) async fn outbound(
    state: &SharedData,
    task: ServedTask,
    named: Named,
    mut response: Value,
) -> Result<Value, MediatorError> {
    if state.config.security.did_privacy_mode != DidPrivacyMode::Permissive {
        return Ok(response);
    }
    let Some(paths) = paths(task) else {
        return Ok(response);
    };
    let Some(payload) = response.get_mut("payload") else {
        return Ok(response);
    };

    // Record only what the task created, and only with the DID the request
    // named for it, so a caller cannot store DIDs it did not add.
    for path in paths.created {
        let mut created = Vec::new();
        for_each_string(payload, path, &mut |hash| created.push(hash.clone()));
        for hash in created {
            if let Some(did) = named.get(&hash) {
                state.database.did_record_set(&hash, did).await?;
            }
        }
    }

    let mut hashes = Vec::new();
    for path in paths.response {
        for_each_string(payload, path, &mut |hash| {
            if !named.contains_key(hash.as_str()) {
                hashes.push(hash.clone());
            }
        });
    }
    let stored = state.database.did_records_get(&hashes).await?;
    let mut missing = 0usize;
    for path in paths.response {
        for_each_string(payload, path, &mut |value| match named
            .get(value.as_str())
            .or_else(|| stored.get(value.as_str()))
        {
            Some(did) => *value = did.clone(),
            None => missing += 1,
        });
    }
    if missing > 0 {
        tracing::error!(
            task = ?task,
            missing,
            "permissive DID privacy mode: hashes with no DID record left in a response"
        );
    }
    Ok(response)
}

/// Call `f` on every string at `path` in `value`: dotted members, `[]` for
/// each item of an array. A member that is absent or not a string is skipped.
fn for_each_string(value: &mut Value, path: &str, f: &mut dyn FnMut(&mut String)) {
    let (head, rest) = match path.split_once('.') {
        Some((head, rest)) => (head, Some(rest)),
        None => (path, None),
    };
    let (key, each) = match head.strip_suffix("[]") {
        Some(key) => (key, true),
        None => (head, false),
    };
    let Some(member) = value.get_mut(key) else {
        return;
    };
    let mut visit = |v: &mut Value| match rest {
        Some(rest) => for_each_string(v, rest, f),
        None => {
            if let Value::String(s) = v {
                f(s);
            }
        }
    };
    if each {
        if let Value::Array(items) = member {
            items.iter_mut().for_each(&mut visit);
        }
    } else {
        visit(member);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ALICE: &str = "did:example:alice";

    #[test]
    fn test_for_each_string_reaches_nested_arrays() {
        let mut v = json!({ "accounts": [{ "did": "a" }, { "did": "b" }, { "x": 1 }], "did": "c" });
        let mut seen = Vec::new();
        for_each_string(&mut v, "accounts[].did", &mut |s| seen.push(s.clone()));
        for_each_string(&mut v, "did", &mut |s| seen.push(s.clone()));
        for_each_string(&mut v, "missing[]", &mut |s| seen.push(s.clone()));
        assert_eq!(seen, ["a", "b", "c"]);
    }

    #[test]
    fn test_inbound_permissive_hashes_each_did() {
        let mut payload = json!({ "did": ALICE, "add": ["did:example:bob"], "remove": [] });
        let named = inbound(
            DidPrivacyMode::Permissive,
            ServedTask::AccessListUpdate,
            &mut payload,
        )
        .expect("DIDs are accepted");
        let alice = did_identity::did_hash(ALICE);
        let bob = did_identity::did_hash("did:example:bob");
        assert_eq!(payload["did"], alice);
        assert_eq!(payload["add"][0], bob);
        assert_eq!(named.get(&alice).map(String::as_str), Some(ALICE));
        assert_eq!(named.len(), 2);
    }

    #[test]
    fn test_inbound_permissive_refuses_a_hash() {
        let mut payload = json!({ "did": did_identity::did_hash(ALICE) });
        match inbound(
            DidPrivacyMode::Permissive,
            ServedTask::AccountGet,
            &mut payload,
        ) {
            Err(msg) => assert!(msg.contains("vidForm \"vid\""), "{msg}"),
            other => panic!("Expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn test_inbound_strict_refuses_a_did_and_keeps_hashes() {
        let mut payload = json!({ "dids": [ALICE] });
        match inbound(DidPrivacyMode::Strict, ServedTask::AclGet, &mut payload) {
            Err(msg) => assert!(msg.contains("vidForm \"sha256\""), "{msg}"),
            other => panic!("Expected a refusal, got {other:?}"),
        }
        let hash = did_identity::did_hash(ALICE);
        let mut payload = json!({ "dids": [hash.clone()] });
        let named = inbound(DidPrivacyMode::Strict, ServedTask::AclGet, &mut payload)
            .expect("a hash is accepted");
        assert!(named.is_empty());
        assert_eq!(payload["dids"][0], hash);
    }

    #[test]
    fn test_inbound_drops_the_scid_locator() {
        let did = "did:scid:vh:1:abc?src=example.com";
        let mut payload = json!({ "did": did });
        let named = inbound(
            DidPrivacyMode::Permissive,
            ServedTask::AccountAdd,
            &mut payload,
        )
        .expect("accepted");
        let account = did_identity::account_did(did).into_owned();
        assert_eq!(payload["did"], did_identity::did_hash(&account));
        assert_eq!(named.values().next(), Some(&account));
    }

    #[test]
    fn test_vid_form_follows_the_mode_only_where_it_can() {
        use DidPrivacyMode::{Permissive, Strict};
        assert_eq!(
            vid_form(ServedTask::AccountList, Permissive),
            Some(VidForm::Vid)
        );
        assert_eq!(
            vid_form(ServedTask::AccountList, Strict),
            Some(VidForm::Sha256)
        );
        assert_eq!(
            vid_form(ServedTask::MessageList, Permissive),
            Some(VidForm::Sha256)
        );
        assert_eq!(vid_form(ServedTask::Ping, Permissive), None);
    }
}
