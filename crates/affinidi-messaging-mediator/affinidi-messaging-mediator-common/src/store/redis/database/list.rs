use crate::error_codes;
use crate::errors::MediatorError;
use crate::types::messages::{Folder, MessageList, MessageListElement};
use itertools::Itertools;
use redis::{Value, from_redis_value};
use tracing::{Instrument, Level, event, span};

use super::Database;

impl Database {
    /// Retrieves list of messages for the specified DID and folder
    /// The folder can be either Inbox or Outbox
    /// - did_hash: The DID sha256 hash to retrieve messages for
    /// - range: stream ID range to retrieve (defaults to '-' and '+' which gets all messages)
    pub async fn list_messages(
        &self,
        did_hash: &str,
        folder: Folder,
        range: Option<(&str, &str)>,
        limit: u32,
    ) -> Result<MessageList, MediatorError> {
        let _span = span!(
            Level::DEBUG,
            "list_messages",
            did = %crate::log_pseudonym::of_hash(did_hash),
            folder = format!("{:?}", folder),
            range = format!("{:?}", range)
        );
        async move {
            let mut conn = self.get_connection().await?;

            let key = match folder {
                Folder::Inbox => self.keys().receive_q(did_hash),
                Folder::Outbox => self.keys().send_q(did_hash),
            };

            let (start, end) = if let Some((start, end)) = range {
                (start, end)
            } else {
                ("-", "+")
            };
            // The same bounds every backend accepts; anything else is
            // refused here rather than passed to XRANGE.
            crate::store::ops::parse_range_bound(start, false)?;
            crate::store::ops::parse_range_bound(end, true)?;

            let db_response: Value = redis::cmd("XRANGE")
                .arg(&key)
                .arg(start)
                .arg(end)
                .arg("COUNT")
                .arg(limit)
                .query_async(&mut conn)
                .await
                .map_err(|err| {
                    event!(
                        Level::ERROR,
                        did = %crate::log_pseudonym::of_hash(did_hash),
                        "Couldn't get a message list from the database: {}",
                        err
                    );
                    MediatorError::database_from_redis(
                        error_codes::DB_OPERATION_ERROR,
                        "NA".into(),
                        &err,
                        format!(
                            "Couldn't get the {folder:?} message list from the database for DID {}: {err}",
                            crate::log_pseudonym::hash_pseudonym(did_hash)
                        ),
                    )
                })?;

            // The following should really be a Impl FromRedisValue for MessageList
            // But I don't want to poison the affinidi-messaging-sdk crate with Redis and internal details
            // So I'm going to manually parse the response here
            // We could have an internal/external SDK - but that's a lot of work
            let mut messages: MessageList = Vec::new();

            // Redis response is
            // Bulk([bulk(string(id), bulk(string(field), string(field))])

            fn _error<T>(e: T, did: &str) -> MediatorError
            where
                T: std::fmt::Display,
            {
                event!(
                    Level::ERROR,
                    did = %crate::log_pseudonym::of_hash(did),
                    "Couldn't parse a message list: {}",
                    e
                );
                MediatorError::DatabaseError(
                    error_codes::DB_PARSE_ERROR,
                    "NA".into(),
                    format!(
                        "Couldn't parse a message list for DID {}: {e}",
                        crate::log_pseudonym::hash_pseudonym(did)
                    ),
                )
            }

            let items: Vec<Value> =
                from_redis_value(db_response).map_err(|e| _error(e, did_hash))?;

            for item in items {
                // item = Bulk(string(id), Bulk(fields...))
                let item: Vec<Value> = from_redis_value(item).map_err(|e| _error(e, did_hash))?;
                let mut msg_element = MessageListElement::default();

                let stream_id: String =
                    from_redis_value(item[0].clone()).map_err(|e| _error(e, did_hash))?;
                match folder {
                    Folder::Inbox => {
                        msg_element.receive_id = Some(stream_id.clone());
                    }
                    Folder::Outbox => {
                        msg_element.send_id = Some(stream_id.clone());
                    }
                }

                msg_element.timestamp = stream_id
                    .split('-')
                    .next()
                    .unwrap_or("")
                    .parse()
                    .unwrap_or(0);

                let fields: Vec<String> =
                    from_redis_value(item[1].clone()).map_err(|e| _error(e, did_hash))?;

                for (k, v) in fields.iter().tuples() {
                    match k.as_str() {
                        "MSG_ID" => msg_element.msg_id.clone_from(v),
                        "BYTES" => msg_element.size = v.parse().unwrap_or(0),
                        "FROM" => msg_element.from_address = Some(v.clone()),
                        "TO" => msg_element.to_address = Some(v.clone()),
                        _ => {}
                    }
                }
                messages.push(msg_element);
            }

            Ok(messages)
        }
        .instrument(_span)
        .await
    }
}
