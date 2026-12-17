//! Serving the 0.2 version of a task beside its 0.1.
//!
//! Seven tasks have a 0.2 that changes the wire without extending 0.1, so a
//! 0.1 client cannot be routed to it: `ping`, `account/{get,list,add,update}`,
//! `audit/list` and `message/status`. The mediator serves both versions until
//! 0.1 is withdrawn.
//!
//! The two versions differ in a handful of members, so each task keeps one
//! handler. A 0.2 request has already been accepted under its own 0.2 rules
//! (freshness, issuer binding, proof, spec policy). It is then rewritten as the
//! 0.1 request its handler takes, and the handler's reply is rewritten as the
//! 0.2 response. The rewritten reply is parsed as the generated 0.2
//! `Response`, so a rewrite that drifts from the spec fails here instead of
//! reaching a client.
//!
//! What moves, per the specs' "Changes from 0.1":
//!
//! | Task | Request | Response |
//! |---|---|---|
//! | `messaging/ping` | — | `serverTime` → `respondedAt` |
//! | `messaging/account/{get,add,update}` | — | `account.lastReceivedAt` / `lastAuthenticatedAt`: Unix seconds → RFC 3339 |
//! | `messaging/account/list` | — | the same, on each of `accounts` |
//! | `audit/list` | `limit` → `pageSize` | `cursor` → `nextCursor`; `truncated` removed |
//! | `messaging/message/status` | — | `statuses[].at` → `reachedAt` |
//!
//! `messaging/account/{get,list,add,update}` 0.3 are served the same way,
//! by the same 0.1 handlers. On top of the 0.2 rewrite, a 0.3 request is
//! first checked against its own generated `Payload` (list 0.3 bounds its
//! cursor), and its `requirePq` (add, update) is taken off the request and
//! handed to the handler beside it ([`NewerVersion::take_require_pq`]); every
//! account the reply returns gains its stored `requirePq`
//! ([`NewerVersion::to_newer_response`]).
//!
//! `messaging/monitor/event` is pushed, not served: at 0.2 to a subscription
//! opened with subscribe 0.1, at 0.3 to one opened with subscribe 0.2, and at
//! 0.4 to one opened with subscribe 0.3 (see `crate::monitor`).
//! `messaging/monitor/subscribe` 0.2 and 0.3 extend 0.1 with requests 0.1's
//! handler cannot take, so each is served as its own task
//! (`ServedTask::MonitorSubscribeV0_2`, `ServedTask::MonitorSubscribeV0_3`),
//! not through this rewrite; so is `messaging/stats/show` 0.2
//! (`ServedTask::StatsShowV0_2`), whose response gains members.

// The 0.2 account types are deprecated by their 0.3; both are served.
#![allow(deprecated)]

use std::str::FromStr;

use serde_json::{Map, Value};
use trust_tasks_rs::{Payload, SpecPolicy, TrustTask, TypeUri};

use super::trust_tasks::ServedTask;
use crate::task_specs::audit;
use crate::task_specs::messaging::{account, message, ping};

/// A task served at 0.2 beside its 0.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NewerVersion {
    Ping,
    AccountGet,
    AccountList,
    AccountAdd,
    AccountUpdate,
    AuditList,
    MessageStatus,
    /// `messaging/account/get` 0.3.
    AccountGetV0_3,
    /// `messaging/account/list` 0.3.
    AccountListV0_3,
    /// `messaging/account/add` 0.3.
    AccountAddV0_3,
    /// `messaging/account/update` 0.3.
    AccountUpdateV0_3,
}

impl NewerVersion {
    /// Every task served at a version newer than its handler's.
    pub(crate) const ALL: &'static [NewerVersion] = &[
        NewerVersion::Ping,
        NewerVersion::AccountGet,
        NewerVersion::AccountList,
        NewerVersion::AccountAdd,
        NewerVersion::AccountUpdate,
        NewerVersion::AuditList,
        NewerVersion::MessageStatus,
        NewerVersion::AccountGetV0_3,
        NewerVersion::AccountListV0_3,
        NewerVersion::AccountAddV0_3,
        NewerVersion::AccountUpdateV0_3,
    ];

    /// Whether this version's account view carries `requirePq` (0.3).
    pub(crate) fn reports_require_pq(self) -> bool {
        matches!(
            self,
            NewerVersion::AccountGetV0_3
                | NewerVersion::AccountListV0_3
                | NewerVersion::AccountAddV0_3
                | NewerVersion::AccountUpdateV0_3
        )
    }

    /// Check a 0.3 request against its own generated `Payload`, and take its
    /// `requirePq` off it (add and update), so the 0.1 handler is given a
    /// request it can parse. `Err` names what the 0.3 schema refused.
    pub(crate) fn take_require_pq(
        self,
        doc: &mut TrustTask<Value>,
    ) -> Result<Option<bool>, String> {
        fn check<P: serde::de::DeserializeOwned>(payload: &Value) -> Result<P, String> {
            serde_json::from_value::<P>(payload.clone()).map_err(|e| e.to_string())
        }
        let require_pq = match self {
            NewerVersion::AccountGetV0_3 => {
                check::<account::get::v0_3::Payload>(&doc.payload)?;
                None
            }
            NewerVersion::AccountListV0_3 => {
                check::<account::list::v0_3::Payload>(&doc.payload)?;
                None
            }
            NewerVersion::AccountAddV0_3 => {
                check::<account::add::v0_3::Payload>(&doc.payload)?.require_pq
            }
            NewerVersion::AccountUpdateV0_3 => {
                check::<account::update::v0_3::Payload>(&doc.payload)?.require_pq
            }
            _ => return Ok(None),
        };
        if let Some(payload) = doc.payload.as_object_mut() {
            payload.remove("requirePq");
        }
        Ok(require_pq)
    }

    /// The newer request type URI.
    pub(crate) fn type_uri(self) -> TypeUri {
        match self {
            NewerVersion::Ping => uri::<ping::v0_2::Payload>(),
            NewerVersion::AccountGet => uri::<account::get::v0_2::Payload>(),
            NewerVersion::AccountList => uri::<account::list::v0_2::Payload>(),
            NewerVersion::AccountAdd => uri::<account::add::v0_2::Payload>(),
            NewerVersion::AccountUpdate => uri::<account::update::v0_2::Payload>(),
            NewerVersion::AuditList => uri::<audit::list::v0_2::Payload>(),
            NewerVersion::MessageStatus => uri::<message::status::v0_2::Payload>(),
            NewerVersion::AccountGetV0_3 => uri::<account::get::v0_3::Payload>(),
            NewerVersion::AccountListV0_3 => uri::<account::list::v0_3::Payload>(),
            NewerVersion::AccountAddV0_3 => uri::<account::add::v0_3::Payload>(),
            NewerVersion::AccountUpdateV0_3 => uri::<account::update::v0_3::Payload>(),
        }
    }

    /// The newer spec's presence rules (proof, `issuedAt`, recipient).
    pub(crate) fn spec_policy(self) -> SpecPolicy {
        match self {
            NewerVersion::Ping => SpecPolicy::of::<ping::v0_2::Payload>(),
            NewerVersion::AccountGet => SpecPolicy::of::<account::get::v0_2::Payload>(),
            NewerVersion::AccountList => SpecPolicy::of::<account::list::v0_2::Payload>(),
            NewerVersion::AccountAdd => SpecPolicy::of::<account::add::v0_2::Payload>(),
            NewerVersion::AccountUpdate => SpecPolicy::of::<account::update::v0_2::Payload>(),
            NewerVersion::AuditList => SpecPolicy::of::<audit::list::v0_2::Payload>(),
            NewerVersion::MessageStatus => SpecPolicy::of::<message::status::v0_2::Payload>(),
            NewerVersion::AccountGetV0_3 => SpecPolicy::of::<account::get::v0_3::Payload>(),
            NewerVersion::AccountListV0_3 => SpecPolicy::of::<account::list::v0_3::Payload>(),
            NewerVersion::AccountAddV0_3 => SpecPolicy::of::<account::add::v0_3::Payload>(),
            NewerVersion::AccountUpdateV0_3 => SpecPolicy::of::<account::update::v0_3::Payload>(),
        }
    }

    /// The 0.1 task whose handler serves this version.
    pub(crate) fn base(self) -> ServedTask {
        match self {
            NewerVersion::Ping => ServedTask::Ping,
            NewerVersion::AccountGet | NewerVersion::AccountGetV0_3 => ServedTask::AccountGet,
            NewerVersion::AccountList | NewerVersion::AccountListV0_3 => ServedTask::AccountList,
            NewerVersion::AccountAdd | NewerVersion::AccountAddV0_3 => ServedTask::AccountAdd,
            NewerVersion::AccountUpdate | NewerVersion::AccountUpdateV0_3 => {
                ServedTask::AccountUpdate
            }
            NewerVersion::AuditList => ServedTask::AuditList,
            NewerVersion::MessageStatus => ServedTask::MessageStatus,
        }
    }

    /// The task a request type URI names at 0.2, if any. A `#response` is not
    /// a request and is never matched.
    pub(crate) fn from_type_uri(uri: &TypeUri) -> Option<Self> {
        Self::ALL.iter().copied().find(|v| v.type_uri() == *uri)
    }

    /// Rewrite an accepted 0.2 request as the 0.1 request its handler takes.
    pub(crate) fn to_v0_1_request(self, mut doc: TrustTask<Value>) -> TrustTask<Value> {
        doc.type_uri = self.base().type_uri();
        if self == NewerVersion::AuditList
            && let Some(payload) = doc.payload.as_object_mut()
        {
            rename(payload, "limit", "pageSize");
        }
        doc
    }

    /// Rewrite the 0.1 handler's reply as the 0.2 response.
    ///
    /// Only a `#response` to the 0.1 request is rewritten. Anything else (a
    /// `trust-task-error` document, for one) carries no version-specific
    /// members and passes through unchanged.
    #[cfg(test)]
    pub(crate) fn to_v0_2_response(self, reply: Value) -> Result<Value, String> {
        self.to_newer_response(reply, &Default::default())
    }

    /// The DID hashes of the accounts a 0.1 handler's reply returns, for
    /// [`to_newer_response`](Self::to_newer_response) to look up.
    pub(crate) fn reply_accounts(reply: &Value) -> Vec<String> {
        let payload = &reply["payload"];
        let one = payload.get("account").into_iter();
        let many = payload
            .get("accounts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten();
        one.chain(many)
            .filter_map(|a| a.get("did").and_then(Value::as_str))
            .map(str::to_string)
            .collect()
    }

    /// Rewrite the 0.1 handler's reply as the newer version's response. For a
    /// 0.3 account task, each returned account gains its `requirePq` from
    /// `require_pq` (keyed by its `did`; absent means `false`).
    pub(crate) fn to_newer_response(
        self,
        mut reply: Value,
        require_pq: &std::collections::HashMap<String, bool>,
    ) -> Result<Value, String> {
        let v0_1 = format!("{}#response", self.base().type_uri());
        if reply.get("type").and_then(Value::as_str) != Some(v0_1.as_str()) {
            return Ok(reply);
        }
        let Some(doc) = reply.as_object_mut() else {
            return Ok(reply);
        };
        doc.insert(
            "type".into(),
            Value::String(format!("{}#response", self.type_uri())),
        );
        let payload = doc
            .get_mut("payload")
            .and_then(Value::as_object_mut)
            .ok_or("the 0.1 reply has no payload object")?;

        let reports_require_pq = self.reports_require_pq();
        let account_view = |account: &mut Map<String, Value>| -> Result<(), String> {
            activity_instants_to_rfc3339(account)?;
            if reports_require_pq {
                let on = account
                    .get("did")
                    .and_then(Value::as_str)
                    .and_then(|did| require_pq.get(did))
                    .copied()
                    .unwrap_or(false);
                account.insert("requirePq".into(), Value::Bool(on));
            }
            Ok(())
        };
        match self {
            NewerVersion::Ping => rename(payload, "serverTime", "respondedAt"),
            NewerVersion::AccountGet
            | NewerVersion::AccountAdd
            | NewerVersion::AccountUpdate
            | NewerVersion::AccountGetV0_3
            | NewerVersion::AccountAddV0_3
            | NewerVersion::AccountUpdateV0_3 => {
                if let Some(account) = payload.get_mut("account").and_then(Value::as_object_mut) {
                    account_view(account)?;
                }
            }
            NewerVersion::AccountList | NewerVersion::AccountListV0_3 => {
                if let Some(accounts) = payload.get_mut("accounts").and_then(Value::as_array_mut) {
                    for account in accounts.iter_mut().filter_map(Value::as_object_mut) {
                        account_view(account)?;
                    }
                }
            }
            NewerVersion::AuditList => {
                payload.remove("truncated");
                rename(payload, "cursor", "nextCursor");
            }
            NewerVersion::MessageStatus => {
                if let Some(statuses) = payload.get_mut("statuses").and_then(Value::as_array_mut) {
                    for status in statuses.iter_mut().filter_map(Value::as_object_mut) {
                        rename(status, "at", "reachedAt");
                    }
                }
            }
        }

        let payload = Value::Object(payload.clone());
        self.check_response(payload)?;
        Ok(reply)
    }

    /// Parse a rewritten payload as the generated 0.2 `Response`.
    fn check_response(self, payload: Value) -> Result<(), String> {
        fn parse<R: serde::de::DeserializeOwned>(payload: Value) -> Result<(), String> {
            serde_json::from_value::<R>(payload)
                .map(|_| ())
                .map_err(|e| format!("the rewritten response does not match its schema: {e}"))
        }
        match self {
            NewerVersion::Ping => parse::<ping::v0_2::Response>(payload),
            NewerVersion::AccountGet => parse::<account::get::v0_2::Response>(payload),
            NewerVersion::AccountList => parse::<account::list::v0_2::Response>(payload),
            NewerVersion::AccountAdd => parse::<account::add::v0_2::Response>(payload),
            NewerVersion::AccountUpdate => parse::<account::update::v0_2::Response>(payload),
            NewerVersion::AuditList => parse::<audit::list::v0_2::Response>(payload),
            NewerVersion::MessageStatus => parse::<message::status::v0_2::Response>(payload),
            NewerVersion::AccountGetV0_3 => parse::<account::get::v0_3::Response>(payload),
            NewerVersion::AccountListV0_3 => parse::<account::list::v0_3::Response>(payload),
            NewerVersion::AccountAddV0_3 => parse::<account::add::v0_3::Response>(payload),
            NewerVersion::AccountUpdateV0_3 => parse::<account::update::v0_3::Response>(payload),
        }
    }
}

fn uri<P: Payload>() -> TypeUri {
    TypeUri::from_str(P::TYPE_URI).expect("generated payload has a valid type URI")
}

fn rename(obj: &mut Map<String, Value>, from: &str, to: &str) {
    if let Some(v) = obj.remove(from) {
        obj.insert(to.to_string(), v);
    }
}

/// 0.1 carries an account's activity instants as Unix seconds; 0.2 as RFC 3339.
fn activity_instants_to_rfc3339(account: &mut Map<String, Value>) -> Result<(), String> {
    for key in ["lastReceivedAt", "lastAuthenticatedAt"] {
        let Some(value) = account.get(key) else {
            continue;
        };
        let rfc3339 = match value {
            Value::Number(n) => {
                let secs = n
                    .as_i64()
                    .ok_or_else(|| format!("{key} is not a whole number of seconds"))?;
                affinidi_time::from_unix_seconds(secs)
                    .and_then(|at| affinidi_time::format_rfc3339_secs(at).ok())
                    .ok_or_else(|| format!("{key} is out of range"))?
            }
            Value::Null => {
                account.remove(key);
                continue;
            }
            other => return Err(format!("{key} is {other}, not Unix seconds")),
        };
        account.insert(key.to_string(), Value::String(rfc3339));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reply(task: NewerVersion, payload: Value) -> Value {
        json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000002",
            "type": format!("{}#response", task.base().type_uri()),
            "threadId": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "issuer": "did:example:mediator",
            "recipient": "did:example:alice",
            "payload": payload,
        })
    }

    #[test]
    fn every_newer_version_is_a_distinct_newer_uri_of_its_base() {
        let mut seen = std::collections::HashSet::new();
        for &v in NewerVersion::ALL {
            let new = v.type_uri().to_string();
            let old = v.base().type_uri().to_string();
            assert!(seen.insert(new.clone()), "{v:?} duplicates a type URI");
            let suffix = if v.reports_require_pq() {
                "/0.3"
            } else {
                "/0.2"
            };
            assert!(new.ends_with(suffix), "{v:?}: {new}");
            assert_eq!(new.trim_end_matches(suffix), old.trim_end_matches("/0.1"));
            assert_eq!(NewerVersion::from_type_uri(&v.type_uri()), Some(v));
            assert_eq!(ServedTask::from_type_uri(&v.type_uri()), None);
        }
    }

    #[test]
    fn a_v0_2_request_runs_as_v0_1() {
        let doc: TrustTask<Value> = serde_json::from_value(json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "type": NewerVersion::AuditList.type_uri().to_string(),
            "payload": {"limit": 50, "cursor": "abc"},
        }))
        .unwrap();
        let doc = NewerVersion::AuditList.to_v0_1_request(doc);
        assert_eq!(doc.type_uri, ServedTask::AuditList.type_uri());
        assert_eq!(doc.payload, json!({"pageSize": 50, "cursor": "abc"}));
    }

    #[test]
    fn ping_reply_names_responded_at() {
        let out = NewerVersion::Ping
            .to_v0_2_response(reply(
                NewerVersion::Ping,
                json!({"status": "ok", "nonce": "n1", "protocols": ["didcomm", "tsp"],
                       "serverTime": "2026-10-27T10:00:00Z"}),
            ))
            .unwrap();
        assert_eq!(
            out["type"],
            format!("{}#response", NewerVersion::Ping.type_uri())
        );
        assert_eq!(out["payload"]["respondedAt"], "2026-10-27T10:00:00Z");
        assert!(out["payload"].get("serverTime").is_none());
    }

    #[test]
    fn audit_reply_pages_with_next_cursor() {
        let out = NewerVersion::AuditList
            .to_v0_2_response(reply(
                NewerVersion::AuditList,
                json!({"entries": [], "cursor": "next", "truncated": true}),
            ))
            .unwrap();
        assert_eq!(out["payload"], json!({"entries": [], "nextCursor": "next"}));

        let last = NewerVersion::AuditList
            .to_v0_2_response(reply(
                NewerVersion::AuditList,
                json!({"entries": [], "truncated": false}),
            ))
            .unwrap();
        assert_eq!(last["payload"], json!({"entries": []}));
    }

    #[test]
    fn message_status_reply_names_reached_at() {
        let out = NewerVersion::MessageStatus
            .to_v0_2_response(reply(
                NewerVersion::MessageStatus,
                json!({"statuses": [{"msgId": "m1", "state": "delivered",
                                     "at": "2026-10-27T10:00:00Z"}]}),
            ))
            .unwrap();
        let status = &out["payload"]["statuses"][0];
        assert_eq!(status["reachedAt"], "2026-10-27T10:00:00Z");
        assert!(status.get("at").is_none());
    }

    #[test]
    fn account_activity_instants_become_rfc3339() {
        let mut account = Map::new();
        account.insert("lastReceivedAt".into(), json!(1_793_095_200));
        account.insert("lastAuthenticatedAt".into(), Value::Null);
        activity_instants_to_rfc3339(&mut account).unwrap();
        assert_eq!(account["lastReceivedAt"], "2026-10-27T10:00:00Z");
        assert!(!account.contains_key("lastAuthenticatedAt"));
        account.insert("lastAuthenticatedAt".into(), json!("yesterday"));
        assert!(activity_instants_to_rfc3339(&mut account).is_err());
    }

    fn account(did: &str) -> Value {
        json!({"did": did, "accountType": "standard", "acl": {},
               "lastReceivedAt": 1_793_095_200})
    }

    #[test]
    fn a_v0_3_account_view_reports_require_pq() {
        let stored =
            std::collections::HashMap::from([("h1".to_string(), true), ("h2".to_string(), false)]);
        for task in [
            NewerVersion::AccountGetV0_3,
            NewerVersion::AccountAddV0_3,
            NewerVersion::AccountUpdateV0_3,
        ] {
            let r = reply(task, json!({"account": account("h1")}));
            assert_eq!(NewerVersion::reply_accounts(&r), vec!["h1".to_string()]);
            let out = task.to_newer_response(r, &stored).unwrap();
            assert_eq!(out["payload"]["account"]["requirePq"], true, "{task:?}");
            assert_eq!(
                out["payload"]["account"]["lastReceivedAt"],
                "2026-10-27T10:00:00Z"
            );
        }
        // Every listed account carries it; one not looked up reads as false.
        let r = reply(
            NewerVersion::AccountListV0_3,
            json!({"accounts": [account("h1"), account("h2"), account("h3")]}),
        );
        assert_eq!(NewerVersion::reply_accounts(&r).len(), 3);
        let out = NewerVersion::AccountListV0_3
            .to_newer_response(r, &stored)
            .unwrap();
        let flags: Vec<_> = out["payload"]["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["requirePq"].clone())
            .collect();
        assert_eq!(flags, vec![json!(true), json!(false), json!(false)]);
    }

    #[test]
    fn a_v0_2_account_view_has_no_require_pq() {
        let out = NewerVersion::AccountGet
            .to_v0_2_response(reply(
                NewerVersion::AccountGet,
                json!({"account": account("h1")}),
            ))
            .unwrap();
        assert!(out["payload"]["account"].get("requirePq").is_none());
    }

    fn request(task: NewerVersion, payload: Value) -> TrustTask<Value> {
        serde_json::from_value(json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "type": task.type_uri().to_string(),
            "payload": payload,
        }))
        .unwrap()
    }

    #[test]
    fn a_v0_3_request_hands_over_require_pq() {
        for task in [
            NewerVersion::AccountUpdateV0_3,
            NewerVersion::AccountAddV0_3,
        ] {
            let mut payload = json!({"did": "h1", "requirePq": true});
            if task == NewerVersion::AccountAddV0_3 {
                payload["accountType"] = json!("standard");
            }
            let mut doc = request(task, payload);
            assert_eq!(task.take_require_pq(&mut doc), Ok(Some(true)), "{task:?}");
            assert!(doc.payload.get("requirePq").is_none());
            let doc = task.to_v0_1_request(doc);
            assert_eq!(doc.type_uri, task.base().type_uri());
        }
        // Omitted: no change asked for.
        let mut doc = request(NewerVersion::AccountUpdateV0_3, json!({"did": "h1"}));
        assert_eq!(
            NewerVersion::AccountUpdateV0_3.take_require_pq(&mut doc),
            Ok(None)
        );
        // Not a boolean: refused under the 0.3 schema.
        let mut doc = request(
            NewerVersion::AccountUpdateV0_3,
            json!({"did": "h1", "requirePq": "yes"}),
        );
        assert!(
            NewerVersion::AccountUpdateV0_3
                .take_require_pq(&mut doc)
                .is_err()
        );
        // An older version never takes it.
        let mut doc = request(NewerVersion::AccountUpdate, json!({"did": "h1"}));
        assert_eq!(
            NewerVersion::AccountUpdate.take_require_pq(&mut doc),
            Ok(None)
        );
    }

    #[test]
    fn a_v0_3_list_cursor_is_bounded() {
        let mut doc = request(
            NewerVersion::AccountListV0_3,
            json!({"cursor": "x".repeat(1025)}),
        );
        assert!(
            NewerVersion::AccountListV0_3
                .take_require_pq(&mut doc)
                .is_err()
        );
        let mut doc = request(NewerVersion::AccountListV0_3, json!({"cursor": "abc"}));
        assert_eq!(
            NewerVersion::AccountListV0_3.take_require_pq(&mut doc),
            Ok(None)
        );
    }

    #[test]
    fn an_error_reply_passes_through() {
        let err = json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000003",
            "type": "https://trusttasks.org/spec/trust-task-error/0.1",
            "payload": {"code": "malformedRequest"},
        });
        assert_eq!(
            NewerVersion::Ping.to_v0_2_response(err.clone()).unwrap(),
            err
        );
    }

    #[test]
    fn a_reply_that_breaks_the_v0_2_schema_is_refused() {
        // A ping reply with no `serverTime` has no `respondedAt`, which 0.2
        // requires, so it cannot be sent as 0.2.
        let out = NewerVersion::Ping.to_v0_2_response(reply(
            NewerVersion::Ping,
            json!({"status": "ok", "nonce": "n1", "protocols": []}),
        ));
        assert!(out.is_err());
    }
}
