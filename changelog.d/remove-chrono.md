### Breaking — chrono removed from the public APIs and from every crate

Part of the coordinated chrono removal across the Affinidi crates
(affinidi/affinidi-tdk-rs#1176; chrono is unmaintained, RUSTSEC-2026-0543).
No crate in this workspace depends on chrono any more, and no chrono type
crosses a public API: instants are `std::time::SystemTime`, spans
`std::time::Duration`, and the clock is read with `affinidi_time::now()`.

- `affinidi-messaging-mediator`: `SharedData::service_start_timestamp` is a
  `SystemTime` (was `chrono::DateTime<Utc>`). In the internal, doc-hidden
  `monitor` module, `TrafficEvent::at` and `MembershipEvent::at` are
  `SystemTime` too.
- `affinidi-messaging-mediator-admin`: `PurgePlan::previewed_at` is a
  `SystemTime`.
- Nothing on the wire, in the store or in logs changes form. Every timestamp
  is written exactly as chrono wrote it: serialized fields (`startedAt`,
  `surveyedAt`, `snapshotAt`, `receivedAt`, `deliveredAt`, monitor
  `occurredAt` / `expiresAt`) in UTC with `Z` and 0, 3, 6 or 9 fractional
  digits; whole-second stamps (`issuedAt`, mux `expiresAt`, `lastReceivedAt`
  when converted from Unix seconds) as `…:SSZ`; the health check's `Started: UTC
  YYYY-MM-DD HH:MM:SS`; the console's script output and the setup tool's recap
  with a `+00:00` offset. Membership events published across instances still
  read in both directions during a rolling upgrade.
- One difference in an error text: a `messaging/mux` request whose
  `expiresAt` is not RFC 3339 is refused as before, with the parser's message
  now naming the rejected value.
- The mediator console's local-time columns read the system time zone through
  `jiff` (already in the graph), not chrono.
- chrono is still in the dependency graph, transitively only, through
  `vta-sdk` 0.109 and the `affinidi-vc` 0.3.4 it pulls in; the
  RUSTSEC-2026-0543 ignore stays for that path alone until a VTI release drops
  it.
