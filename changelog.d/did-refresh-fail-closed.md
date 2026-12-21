### Security — Forced DID re-resolution is opt-in, gated on the DID it fetches

- Re-resolving a sender DID whose cached document lacks the key a message
  names is now off unless the code path turned it on for that one DID. Before,
  it was on everywhere except where a path turned it off, so a path that
  forgot to could make the mediator fetch a DID of a sender's choosing again.
- The account check runs on the DID that is re-resolved. A TSP login
  re-resolves its VID only when the VID has an account here and is the
  challenge session's account; inbound TSP to the mediator, the DIDComm
  login and token refresh, and every other inbound DIDComm message to the
  mediator (including re-wrapped relay layers) re-resolve only the sender the
  envelope names, and only if it has an account here. Another DID named
  inside the message (a nested signer, say) is not re-resolved. The VTA
  loopback re-resolves the VTA's DID only.
- A re-resolution that fails no longer leaves the DID uncached: the document
  that was cached is put back, so its current keys keep working, at most once
  per DID an hour, so a DID whose host keeps failing still expires as it did
  before re-resolution existed.
- A sender naming an account that exists here, with a key id its DID does not
  publish, can still cause one re-resolution of that DID every 30 seconds,
  inside the global budget (20 at once, 10 a second).
