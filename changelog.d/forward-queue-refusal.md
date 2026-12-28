### Fixed — A full queue at the next mediator holds up only the refused message

- When the next hop refuses a forwarded message because of a queue limit
  (`limits.queue.peer`, `.sender` or `.recipient`), only that message waits and
  is tried again. Previously it counted as a failure of the next hop, so every
  message for that mediator waited up to `max_backoff_ms`.
- The refused message waits for its own backoff and at least 30 s, up to
  `max_retries` times. It is then dropped, and its sender gets the
  `e.p.me.res.forwarding.abandoned` report as before, whose comment now says a
  queue was full.
- Messages waiting for a retry take at most half of the entries the forwarding
  processor holds for one endpoint.
