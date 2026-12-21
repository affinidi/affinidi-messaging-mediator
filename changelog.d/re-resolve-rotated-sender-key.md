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
  tag or signature under a key the document lists.
- With `[did_resolver] service_address` set, `did:web` and `did:webvh` are
  re-resolved through the cache server, which may still hold the old
  document.
