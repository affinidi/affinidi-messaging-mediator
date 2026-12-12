### Added — A live socket can ask for its stored inbox again

- A Message Pickup 3.0 `live-delivery-change` may now carry
  `"redeliver": true` (with `"live_delivery": true`). On a socket whose live
  delivery is already on, the mediator pushes that session's stored inbox to
  the socket again, the same drain it runs when live delivery turns on
  (at-least-once, fetched without deleting, at most 1000 messages). It is how a
  client answers the resync `status` the mediator sends after a live push it
  could not queue, without turning live delivery off and on.
- Only the asking session's own inbox, to its own socket. Refused, silently,
  within 5 s of the socket's last redelivery (its activation included) and
  while a redelivery for the DID is still running; the `status` reply is sent
  either way. New counter `ws_redelivery_requests_total{outcome}`.
- Not breaking: the field is opt-in and defaults to `false`. A plain
  `live_delivery: true` on a live socket still redelivers nothing (the SDK's
  receive-leg probe repeats it), and older mediators ignore the field, so a
  client may send it unconditionally and fall back to its periodic catch-up.
  A message the client already had but had not deleted arrives again with the
  same id, as it does on any redelivery.
