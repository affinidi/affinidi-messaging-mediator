### Changed — Trust Tasks framework 0.8

- The mediator, console, admin client and test mediator are on
  `affinidi-messaging-sdk` 0.62, `affinidi-tdk` 0.64 and `trust-tasks-rs` 0.49.
  A refused Trust Task is answered with `trust-task-error/0.7` instead of
  `/0.6`. The payload is the same, with two more standard codes defined:
  `idempotencyKeyReused` and `idempotencyOutcomeUnknown`. A client that compares
  the whole type with one version must accept any `trust-task-error` version.

### Fixed — A signing key added a moment ago is found at once

- A Trust Task proof or a mux statement signed with a key that the cached DID
  document does not list yet was refused until the cached copy ran out
  (`[did_resolver] cache_ttl`, five minutes by default). The mediator now
  resolves the DID once more before it refuses, at most once every 30 seconds
  for a DID.
- The check of a mux member's signing key does the same before it marks the
  member's grant stale.
