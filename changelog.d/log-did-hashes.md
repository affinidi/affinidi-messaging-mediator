### Security — Logs name a customer by DID hash, not raw DID

- INFO, WARN and ERROR lines no longer carry a customer's raw DID; they log
  its DID hash (the SHA-256 the mediator keys accounts by) instead. This
  covers trust-ping, Discover Features and Message Pickup requests, the
  `explicit_allow` login refusal, message store failures, DIDComm v1
  mediation and keylist refusals (the routing key too, as `verkey_hash`:
  a did:key is derived from it), did:scid source record warnings, refused
  Trust Tasks (both `enforce` and `warn`), non-conformant
  envelope warnings, sender/session and authentication mismatches, DID
  resolve and pack failures, refused or unroutable next hops (DIDComm and
  TSP), TSP remote forwarding, mux notices and events that couldn't be
  packed or sealed, relay and TSP WebSocket refusals, Trust Task error
  answers, WebSocket reconnect-churn warnings, and unsent forwarding
  problem reports (including their pack failures).
- What a client is told is unchanged: problem reports still name the DIDs
  the client sent.
- `MediatorError::log_text()` gives the line a log should show: for a
  problem report its log message, not the interpolated report whose args
  can carry raw DIDs; for a `DIDError` the DID's hash, in its field and in
  the reason.
- The operator's own DIDs from configuration (mediator, VTA, admin, blocked
  forwarding DIDs) and peer mediator DIDs are still logged in full. DEBUG
  lines are unchanged.
- Log queries or alerts that match on these lines need updating: structured
  fields were renamed (`did` → `did_hash`, `sender` → `sender_hash`,
  `recipient` → `recipient_hash`, `previous_owner` → `previous_owner_hash`,
  `next` → `next_hash`, `verkey` → `verkey_hash`).
