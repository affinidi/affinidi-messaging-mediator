### Fixed — a self-mediated mediator boots when its VTA cache has expired

- When the VTA routes DIDComm through this same mediator and the cached VTA
  bundle is past its TTL, the mediator tries REST and, when the VTA refuses to
  release keys over REST (as current VTAs do), boots from the expired entry
  with an `ERROR` log instead of failing to start. The entry must still pass
  its HMAC check. (#438)
- The self-mediation probe reads the mediator DID from an expired entry too,
  so an expired cache no longer hides the topology at boot.
- `[secrets] cache_ttl` / `MEDIATOR_SECRETS_CACHE_TTL` now applies when the
  cache is read, not only on the next write: `0` lifts the expiry of an entry
  already written with one, and a longer value extends it.
- `MediatorSecrets::read_vta_cached_bundle` tells an expired entry from an
  absent one (`VtaCacheRead`).
- Docs: the setup guide no longer says a self-mediated mediator is covered by
  the REST fallback.
