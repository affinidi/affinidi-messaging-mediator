### Added — The console shows transit and the mediator's own traffic apart

- The Dashboard's lifetime post-quantum line is now two lines:
  - `transit`: messages the mediator relayed or stored for accounts
    (`totals.receivedByEnvelope`), and their hybrid share;
  - `to mediator`: the mediator's own traffic (pickups, Trust Tasks, the
    console's own polling), from
    `ext["com.affinidi.mediator"].ownByEnvelope`, so it no longer dilutes
    the transit share.
- `mediator-console stats` prints `transit …` and `to_mediator …` lines in
  place of `arrived …`.
- `affinidi-messaging-mediator-admin` adds `own_by_envelope()` and
  `MEDIATOR_STATS_EXT` for reading that member.
- From mediator 0.64, TSP arrivals in the live monitor carry a class too.
