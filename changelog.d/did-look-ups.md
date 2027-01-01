### Changed — DIDs are looked up beside a connection's other messages

- A WebSocket connection goes on reading and delivering while the DID document
  of a message's next hop is looked up. Messages from one sender to one
  recipient keep their order. The limits are listed at the top of
  `src/lookups.rs`.
- A forward to a next hop whose DID does not resolve, and which cannot be
  delivered to an account here, is refused with `74 did.resolve` (503,
  retryable) instead of `73 delivery.refused`.
- A relayed message for an account here whose DID document is not at hand waits
  for the document, in case it names another mediator. If it has not come after
  20 to 30 seconds, the next attempt delivers the message here.
- A mux connection opens before all its stored grants are checked. A member
  whose DID document must be looked up joins a little later, and an `attached`
  event says so. Until then a request for it is refused with `did.resolve`. An
  attach or a grant task waits at most 5 seconds for the documents it names.
- Up to eight messages at a time are delivered to one next-hop endpoint, one at
  a time from a sender to a recipient. A DID the peer could not resolve in time
  delays that message only; for TSP, later ones from that sender to that
  recipient wait for its first retry.
- When an endpoint's queue is full, the sender with the most messages in it
  gives up its newest one until the next reclaim sweep. A message delayed this
  way may arrive after later ones of the same sender.
- Update the mediators at both ends of a relay.
