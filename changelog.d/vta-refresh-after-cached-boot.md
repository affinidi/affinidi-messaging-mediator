### Fixed — A mediator that boots from cached VTA keys fetches fresh ones within seconds

- A mediator booted from its cached VTA bundle (always the case with a
  self-mediated VTA, which it cannot reach before it listens) waited a full
  refresh interval, up to an hour, before its first fetch. Keys the VTA
  published in the meantime — a posture change, a rotation — were in the DID
  document but not in the mediator, so senders using them failed (a hybrid
  TSP message to it failed with an HPKE tag mismatch). It now fetches 15
  seconds after start, and every 5 minutes until one fetch installs fresh
  keys, then at the usual interval.
