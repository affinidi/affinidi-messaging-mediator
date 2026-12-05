### Breaking — A forward to an internal endpoint is refused on arrival

- A DIDComm forward or TSP relay whose next hop advertises an endpoint the
  forwarding egress policy refuses (cloud metadata, a private or loopback
  address, a special-use name such as `*.internal`, plaintext `http`/`ws`) is
  now refused when it arrives, with the uniform `delivery.refused`. Nothing is
  queued. Previously it was queued, dropped on the first send attempt, and the
  sender was told later by an `e.p.me.res.forwarding.endpoint-not-permitted`
  problem report, or not at all if it had no account here.
- Messages the mediator sends on its own behalf to such a next hop are refused
  the same way.
- A client that waited for that problem report now gets the refusal as the
  reply to its send (R3.6). The send-time check still runs, because what a
  name resolves to can change after the forward is queued.
- A deployment whose peer mediators sit on private addresses was already
  refused at send; it now sets `processors.forwarding.egress_allowed_cidrs`
  (see the Added entry) to reach them.
- `mediator-common` exposes the shared policy as
  `tasks::forwarding::forwarding_egress_policy` and `vet_forward_endpoint`.
