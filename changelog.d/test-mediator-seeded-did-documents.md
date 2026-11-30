### Added — the test mediator resolves DID documents a test seeds

- `affinidi-messaging-test-mediator`: `TestMediatorBuilder::did_document(did,
  doc)` and `TestMediatorHandle::seed_did_document(did, doc)` seed a DID
  document into the mediator's DID resolver, so a client whose DID no host
  serves (a `did:webvh` on a test domain) can authenticate over DIDComm or
  TSP and be unpacked from and routed to. A seeded document is consulted
  before the method's stock resolvers; an unseeded DID resolves as before.
  `TestMediatorBuilder::did_resolver_hook` installs a resolver of the test's
  own, and `TestEnvironment::new_with_tsp_auth` wires pure-TSP
  authentication against a mediator the test built. `DidDocument`,
  `DIDCacheClient`, `MethodName`, `Resolver`, `AsyncResolver` and
  `DIDCacheError` are re-exported.
- `affinidi-messaging-mediator`: `MediatorBuilder::did_resolver_hook`
  customises the DID resolver once, before it is shared (the new
  `DidResolverHook` type, held in the new `Config::did_resolver_hooks`).
  The configuration-file path is unchanged.
