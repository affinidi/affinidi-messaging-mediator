### Security — Next-hop addresses with control characters are refused

- A forward (DIDComm or TSP) whose next-hop address holds a control or
  bidirectional formatting character is refused like any other endpoint the
  mediator does not forward to. An entry with such an address already in the
  forwarding queue is dropped, and its sender gets the
  `e.p.me.res.forwarding.endpoint-not-permitted` report. Previously the
  address was used without those characters but logged and reported with them.
- Log lines and reports show such characters escaped (`\n`, `\u{202e}`), in
  the address and in a mediator DID taken from a DID document. Every other
  address is used, logged and reported exactly as written.
