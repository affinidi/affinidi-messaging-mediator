### Breaking — chrono-free Trust Tasks: trust-tasks-rs 0.46, SDK 0.55, affinidi-tdk 0.55

- The workspace moves to the chrono-free TDK generation:
  `affinidi-messaging-sdk` 0.55.1, `affinidi-tdk` 0.55, `affinidi-tdk-common`
  0.10, `affinidi-data-integrity` 0.11, `affinidi-did-resolver-cache-sdk`
  0.11, `affinidi-tsp` 0.7, `didwebvh-rs` 0.10.1, `affinidi-task-utils` 0.2,
  `affinidi-messaging-didcomm-service` 0.43 (test-mediator dev-dependency),
  `trust-tasks-rs` 0.46, `trust-tasks-proof` 0.48 and `trust-tasks-build` 0.4.
- Breaking for anyone who uses the Trust Task types the admin client, the
  console or the test mediator hand out: date-time members such as
  `expiresAt`, `recordedAt`, `receivedAt` or `snapshotAt` are now
  `affinidi_time::Rfc3339Timestamp`, not `chrono::DateTime<Utc>`. A received
  timestamp keeps the text it arrived as, so its `==` compares text; compare
  instants through `.system_time()`.
- No change on the wire: the timestamps the mediator writes (`serverTime`,
  `recordedAt`, a wake's `issuedAt`) are still whole-second UTC (`…Z`).
- The mediator reads every received timestamp as an instant: the freshness
  window and duplicate-execution record (`issuedAt` / `expiresAt`), the
  purge bound (`storedBefore`) and the audit filter (`from` / `to`). A time
  written in another offset (`+05:30`) selects exactly what its UTC form
  does. A consequential task whose acceptance window ends past what the
  clock can represent is refused rather than run unrecorded.
- `vta-sdk` stays at 0.107, which is still on the previous generation; with
  the default `vta` feature its copies of the SDK and the Trust Task crates
  build alongside the new ones (listed in
  `scripts/version-duplicates-allow.txt`) until a `vta-sdk` release on SDK
  0.55 lands. Builds without `vta` (the test mediator's) hold one copy.
