### Changed — Quieter logins and vanished clients; one INFO line per VTA refresh

- DEBUG instead of INFO: the `http_access` line of a successful
  `/authenticate/challenge` (every login and reconnect starts with one; it was
  a quarter of the INFO lines in a staging log) and of a successful DIDComm
  login on `/authenticate`, which `Authentication successful` already records
  at INFO. A failed or slow (1 s or more) request on either route stays INFO,
  and so does the TSP login on `/tsp/authenticate`.
- A WebSocket whose client vanishes (the connection resets without a closing
  handshake) logs its read failure at DEBUG instead of WARN, and its
  `ws.closed` line says `initiator="client_gone"` with the reason
  `client disconnected` (it said `server`, `connection error`). Any other read
  failure (an oversized or malformed frame, another protocol error) is still
  WARN.
- Each completed VTA secrets refresh logs one INFO line,
  `event="vta.refresh" outcome="ok" via=<tsp|didcomm|http> secrets=<n>`; the
  refresh logged nothing at INFO when it succeeded. Its failure WARNs carry
  `event="vta.refresh" outcome="failed"`, and secrets that fail to install
  are one of them.

### Fixed — "Secrets Task channel closed unexpectedly" after each VTA loopback refresh

- The loopback refresh stops the secrets resolver it builds for the VTA
  credential when it is done with it. Dropped without stopping, its task
  warned `Secrets Task channel closed unexpectedly` after every refresh.
