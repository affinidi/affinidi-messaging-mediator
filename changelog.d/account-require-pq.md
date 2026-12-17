### Added — `messaging/account` 0.3: an account's post-quantum requirement

- The mediator serves `messaging/account/{add,get,list,update}` 0.3 beside
  0.1 and 0.2. `add` and `update` take `requirePq`; every account view at 0.3
  returns it. It is stored per account and off unless set; an `update` that
  leaves it out keeps it.
- The account's own controller may set or clear `requirePq` without any
  self-manage capability, and is never refused `selfChangeDenied` for it. An
  administrator may set it on any account it may modify.
- While it is on, a message for the account classified `classical` or
  `unencrypted` (`messaging/monitor/event` 0.4 rule 11, at the layer
  addressed to the account) is refused with `e.p.trust.crypto.pq-required`
  (error code 112) and a `refused` monitor event. Refused: DIDComm v1, a JWE
  without a hybrid ML-KEM `alg`, JWS and plaintext, a TSP sealed box, a TSP
  message HPKE-sealed to a receiver that publishes only an X25519 key, and
  signed-only TSP. A message that cannot be classified (a TSP HPKE message
  for a receiver publishing more than one TSP key, or whose document cannot
  be read) is never refused. Messages already queued are not touched.
- Stored in Redis as the `REQUIRE_PQ` field of the account's `DID:<hash>`
  hash, and in the fjall and memory stores beside the account; fjall records
  written before this release read as off. `AccountUpdate` and
  `DeliveryDecision` gain `require_pq`, and `AccountStore` gains
  `account_require_pq`.
- `account/add` with `requirePq` writes it in the same atomic step that
  creates the account, so the account is never visible without it.
  `AccountStore::account_create` gains a `require_pq` argument (breaking for
  a store implemented outside this workspace).

### Breaking — refusing deliveries for a `requirePq` account

- A sender to an account that sets `requirePq` now gets a problem report for
  a classical or unencrypted message that was queued before (R3.6). Nothing
  changes for an account that does not set it.
