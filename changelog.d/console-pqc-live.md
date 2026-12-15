### Added — The console shows post-quantum protection in live traffic and lifetime counts

- **Live, in the monitor.** Each arrival is tagged by how it was protected
  on arrival (`PQ-1024`, `PQ-768`, `classic`, `plain`). The pane's title
  shows the hybrid share of the classified arrivals beside the TSP share.
  Unclassified arrivals are counted apart as `unknown`, never as classical.
- **Lifetime, on the Dashboard.** Arrivals by class and ML-KEM set, and the
  mediator's post-quantum support: what its build can open, and what its
  own DID advertises. `mediator-console stats` prints the same.
- **Mediator release.** These need mediator 0.64. Against an older one the
  console says the class is not reported (`pq n/a`, `pq not reported`)
  rather than showing a share of nothing.

### Breaking — The admin crate speaks monitor/subscribe 0.3 and stats/show 0.2

These are breaking for code built on `affinidi-messaging-mediator-admin`:

- `MonitorFilter` and `MembershipFilter` are now the `monitor/subscribe`
  0.3 types. `MonitorFilter` gains `envelopes`.
- `MonitorEvent` and `MembershipEvent` are now the `monitor/event` 0.4
  types, with `envelope` and `pq_kem`.
- `MediatorConsole::stats` returns `stats/show` 0.2, with
  `totals.received_by_envelope`, `totals.received_by_pq_kem` and
  `post_quantum`.

A feed asks at 0.3 first. A mediator that refuses it as an unsupported
type is asked at 0.2, then at 0.1, while the feed asks nothing the lower
version cannot give:

- an `envelopes` filter needs 0.3;
- membership events need 0.2.

`MonitorFeed::reports_envelopes` says whether the feed's events carry the
class. `stats` falls back to 0.1 the same way, and reads its answer as 0.2
without the new members. `ENVELOPE_REPORTING_SINCE` (0.64.0) and
`MediatorConsole::serves_envelope_reporting` are new, and
`EnvelopeProtection` and `PqKem` are re-exported.
