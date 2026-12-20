### Changed — Smaller, structured, pseudonymised mediator logs

- DIDs in log lines are keyed pseudonyms: the first 12 hex characters of
  HMAC-SHA256 over the DID's hash, under a per-deployment key the mediator
  creates on first start and keeps in its store (`LOG_PSEUDONYM_KEY`), so they
  are stable across restarts and instances. Lines that printed a DID hash or
  a full DID (including the VTA loopback credential and the root admin) now
  print the pseudonym; storage keys are unchanged. `docs/operations.md`
  explains how to compute the pseudonym of a known DID. The standalone
  forwarding processor reads the same key.
- Live delivery is logged at INFO only when a session turns it on or off
  (`event="ws.live_delivery"`); a client re-asserting it (the SDK's
  receive-leg probe, every ~80 s) and the Message Pickup request itself are
  DEBUG.
- The access log line (`http_access`) no longer repeats `request_id` and
  `method`, which its `request` span carries. A 2xx on `/inbound` and
  `/delete`, and a 503 with `Retry-After`, are DEBUG; other statuses and any
  request taking 1 s or longer stay INFO.
- A queue-limit refusal is one `event="queue.refused"` WARN, at most once a
  minute per gate, sender and recipient, with `refused=` the count it stands
  for; the second WARN the error path wrote is DEBUG. What the client is sent
  is unchanged. The rate limiter remembers at most 1024 pairs.
- WebSocket `ws.connected` / `ws.closed` lines name the DID; `ws.closed`
  says who ended the connection (`initiator` = `client`, `client_gone` or
  `server`), with the close code and reason and the client's own close code
  and reason. A direct socket's streaming register and deregister lines are
  DEBUG (mux members stay INFO).
- The instance id is logged once at start instead of as `uuid=` on every
  streaming line.
- A once-a-minute `event="summary"` INFO line counts connections opened and
  closed, live-delivery changes and queue refusals, and names the most
  refused pairs.
- The Redis store's per-message "stored in database" line is DEBUG.
- Log consumers matching the old prose (`Starting streaming for DID`,
  `MessagePickup live_delivery received`, `FORWARD_*: to_did_hash=`) or
  joining logs to storage by raw DID hash need updating.
