### Changed — A one-line configuration summary at start, and quieter routine requests

- At start the mediator logs one `event="config"` INFO line of its
  operational settings (listen address, API prefix, log level, store kind and
  location, secret backend kind, streaming, TLS, ACL, CORS and DID privacy
  modes, limits) instead of the whole configuration. It names the mediator
  DID, the root admin only by its log pseudonym, the store URL without its
  credentials and the secret backend by its scheme only; no hashes and no
  instance id. The full configuration is DEBUG, with the admin DID as its
  pseudonym and without the mediator DID hash or the instance id.
- DEBUG instead of INFO: `event="pickup.status_request"` (clients poll it
  about every 30 s), the `http_access` line of a successful WebSocket upgrade
  (`ws.connected` records the connection) and of a successful
  `/authenticate/refresh`. A failed or slow (1 s or more) request on either
  route stays INFO.
- The statistics `QueueSurvey` line names the account holding the oldest
  message as `inbox_oldest_did` / `outbox_oldest_did`, its log pseudonym,
  replacing `inbox_oldest_did_hash` / `outbox_oldest_did_hash`, which were
  the raw DID hash. Log consumers reading the old fields need updating.
- The once-a-minute `event="summary"` line counts a WebSocket that closes (or
  is replaced, or loses its DID to another instance) while live delivery is
  on in `live_off`, so `live_on - live_off` is the change in live slots.
  Before, only an explicit turn-off was counted.

### Fixed — Remaining log lines that named a DID or its hash

- DEBUG spans of the Redis store and the HTTP handlers (`database_delete`,
  which was INFO, `list_messages`, `add_account`, the access-list spans,
  `inbox_fetch_handler`, `message_list_handler` and others), the Redis
  store's error lines and error messages, a `DIDError` response's WARN line,
  the session-mismatch refusal, the multiplexing audit and notice warnings,
  `message/delete` failures and the TSP local-store line printed raw DID
  hashes or DIDs. They print the DID's log pseudonym now.

### Security — DIDComm v1 routing-key index on Redis

- Binding a v1 routing verkey now writes the account's reverse index before
  it claims the verkey, and withdraws the entry if the claim loses to another
  account. A failure between the two writes used to leave a live binding the
  index did not list, so keylist-query did not show it and removing the
  account left the verkey resolving to a mailbox that no longer exists.
- Removing an account deletes each of its v1 routing-key bindings only while
  the binding still names that account (compare-and-delete on the single key,
  so it works in cluster mode); an index entry alone no longer removes another
  account's binding.
