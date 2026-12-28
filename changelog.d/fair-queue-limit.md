### Changed — A recipient's queue is shared fairly between its senders

- Once a recipient's inbox is half full, each sender may have 10 messages
  queued there instead of 50, so there is room for every other sender. Only new
  messages are refused; nothing queued is removed.
- The answer is the retryable one of a full inbox (`e.p.limits.queue.recipient`,
  503, `Retry-After`) with its own error code, 113. It is not
  `e.p.limits.queue.peer`, which senders take to mean that the recipient has
  stopped collecting.
- Two settings, both also accepted by `config/patch`:
  `limits.queued_send_messages_per_peer_busy` (default 10) and
  `limits.queued_receive_busy_percent` (default 50). `0` in either keeps the
  previous behaviour, as does `queued_send_messages_per_peer = -1`. An account
  with its own receive limit gets the lower limit in proportion.
- Forwards from other mediators are held to
  `limits.queued_send_messages_per_peer`, as before.
- `queue_limit_refusals_total` has a new `gate` value, `peer_busy`.
- **Behaviour change (R3.6):** a sender with more than 10 messages waiting in a
  busy inbox now gets the 503 earlier. A client that retries it, as the SDK's
  delivery layer does, needs no change.
