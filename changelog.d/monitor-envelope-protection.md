### Added — The monitor and stats report how each message was protected on arrival

- `messaging/monitor/subscribe` 0.3 is served. Its batches are
  `messaging/monitor/event` 0.4. On those batches each classified traffic
  event says how the message was protected as it arrived (`envelope`:
  `pqHybrid`, `classical` or `unencrypted`), with the ML-KEM parameter set
  (`pqKem`) for a hybrid one.
  - The new `envelopes` filter selects by class. An event the mediator did
    not classify never matches it.
  - Subscriptions opened at 0.1 or 0.2 are served exactly as before. They
    never receive the new members.
- The class comes only from what needs no key: the frame's structure and
  the JWE protected header's `alg`. It is the weakest of the layers the
  mediator saw: the envelope addressed to it, any layer it opened, and the
  end-to-end message a routing forward relays.
  - DIDComm v1 envelopes are `classical`.
  - TSP frames are not classified yet: their cleartext envelope does not
    say whether the payload is sealed.
  - A frame that cannot be classified carries no class. It is never
    guessed.
- `messaging/stats/show` 0.2 is served. It adds:
  - `totals.receivedByEnvelope`: inbound frames counted by class, plus
    `unknown`;
  - `totals.receivedByPqKem`: hybrid frames by parameter set;
  - `postQuantum`: whether this build can open hybrid envelopes, which
    parameter sets, and which ML-KEM keys and accept profile the mediator's
    own DID document advertises.
- The counts start at zero on upgrade. They cover every inbound frame,
  including frames addressed to the mediator (pickups, Trust Tasks), so they
  are not a breakdown of `receivedCount`, which counts stored messages.

### Changed — A hybrid DIDComm frame's `received` monitor event is sent once its layers are opened

- For a DIDComm frame whose outer envelope is hybrid post-quantum, the
  `received` event is now sent after the mediator has opened the envelope
  (or decided it will not), instead of before. A layer inside can lower the
  class.
- It is still sent before anything of the message is stored, relayed or
  refused, so the order of a message's events is unchanged. Every other
  frame's `received` event is sent at once, as before.
- Each inbound frame now also increments one or two lifetime counters in
  the store: one more `HINCRBY` on the Redis `GLOBAL` hash, or one more
  counter write on Fjall.
