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
  - TSP frames are classified by their payload code: a cleartext payload is
    `unencrypted`, and a sealed box is `classical`.
  - HPKE-sealed TSP shares one ciphertext code between X25519 and the
    `MLKEM768-X25519` hybrid KEM, so it is classified by the receiver's
    key. A ciphertext too short to hold a hybrid encapsulated key is
    `classical` on sight.
    - A layer addressed to the mediator is `classical`, because its key is
      X25519.
    - Any other HPKE-sealed message is classified by the encryption key
      type the receiver VID publishes (affinidi-tsp 0.7.1):
      - an `MLKEM768-X25519` key (provisional multicodec `0x300000`) makes it
        `pqHybrid` with ML-KEM-768;
      - an X25519 key makes it `classical`;
      - a VID publishing both, or one that does not resolve, leaves it
        unknown.
  - A frame that cannot be classified carries no class. It is never
    guessed.
- `messaging/stats/show` 0.2 is served. It adds:
  - `totals.receivedByEnvelope`: inbound frames counted by class, plus
    `unknown`;
  - `totals.receivedByPqKem`: hybrid frames by parameter set;
  - `postQuantum`: whether this build can open hybrid envelopes, which
    parameter sets, and which ML-KEM keys and accept profile the mediator's
    own DID document advertises.
- `totals.receivedByEnvelope` counts only the messages accepted for another
  party: stored for an account, or queued for relay. A routing forward
  counts as the one message it relays.
  - Traffic addressed to the mediator that it acted on (pickups, Trust Tasks,
    discovery, pings) is counted apart, under
    `ext["com.affinidi.mediator"].ownByEnvelope`, so a console's own polling
    does not dilute the share.
  - A frame that was refused or failed is counted in neither.
- The counts start at zero on upgrade. They are not a breakdown of
  `receivedCount`, which counts stored messages.

### Changed — A hybrid DIDComm frame's `received` monitor event is sent once its layers are opened

- For a DIDComm frame whose outer envelope is hybrid post-quantum, the
  `received` event is now sent after the mediator has opened the envelope
  (or decided it will not), instead of before. A layer inside can lower the
  class. An HPKE-sealed TSP frame whose class waits on its receiver's key
  is held the same way.
- It is still sent before anything of the message is stored, relayed or
  refused, so the order of a message's events is unchanged. Every other
  frame's `received` event is sent at once, as before.
- Each inbound frame handled without error now also increments one or two
  lifetime counters in the store: one more `HINCRBY` on the Redis `GLOBAL` hash, or one more
  counter write on Fjall.
