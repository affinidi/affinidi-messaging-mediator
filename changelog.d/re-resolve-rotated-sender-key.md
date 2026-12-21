### Fixed — A sender that rotated a key is accepted before the DID cache expires

- When a DIDComm message or login names a sender key (the authcrypt `skid`,
  or a JWS signer `kid`) that the mediator's cached DID document does not
  list, the mediator now evicts that DID from its resolver cache, resolves it
  again and retries. Before, a DID that rotated its key-agreement or signing
  key (for example a new `did:webvh` log entry) had every login refused with
  `authcrypt requires the public key of sender ...` until
  `[did_resolver] cache_ttl` expired.
- A TSP message or TSP login whose sender signature does not verify under the
  cached keys re-resolves the sender once the same way, and is opened again
  only if the document changed (a TSP envelope names no key id).
- Bounded: only a cached document of a mutable method (`did:web`,
  `did:webvh`, ...) is refreshed, at most once per DID every 30 seconds, and
  a DIDComm refresh runs only when the named key is missing, never on a bad
  tag or signature under a key the document lists. Across all DIDs, forced
  re-resolutions are capped at 20 at once and 10 a second; past that the
  cached document is used, as before this change. The set of DIDs in their
  cool-down never refuses a new DID: past 10,000 the oldest are forgotten.
- Only for a DID with an account here on the unauthenticated paths: a TSP
  login (`/tsp/authenticate`), a DIDComm login or token refresh, and an
  inbound TSP message addressed to the mediator re-resolve only a sender the
  mediator already has an account for, so naming an unknown DID costs no
  more fetches than before.
- With `[did_resolver] service_address` set, `did:web` and `did:webvh` are
  re-resolved through the cache server, which may still hold the old
  document.

### Security — `/tsp/authenticate` no longer echoes resolver errors

- When the mediator could not resolve the VID of a TSP login, it answered
  `400` with the resolver's error text (`authentication.tsp.resolve`). It
  now answers with the same `401` refusal as a bad signature
  (`authentication.tsp.signature.invalid`, no detail) and logs the reason at
  DEBUG with the DID pseudonymised. A client that told the two apart by
  status or descriptor sees one refusal.
