### Added — ML-DSA signed DIDComm messages from client DIDs

- A signed (JWS) DIDComm message, top-level or inside an encrypted envelope,
  now verifies when its signer's DID document holds an ML-DSA-44, ML-DSA-65 or
  ML-DSA-87 key: a Multikey (`0x1210`, `0x1211`, `0x1212`) or an RFC 9964 `AKP`
  JWK, under the RFC 9964 `alg` `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87`. Behind
  the `post-quantum` feature, which is on by default.
- The resolved key fixes the parameter set. A header `alg` naming another
  parameter set, or a classical `alg` over an ML-DSA key, is refused, and so is
  an ML-DSA `alg` over a classical key. Any `alg` the mediator does not verify,
  `none` included, is refused before the signer's DID is resolved.
- The mediator's own keys are unchanged (Ed25519 signing, X25519 key
  agreement).
- Not yet: Trust Task and `messaging/mux/*` statement proofs
  (`mldsa*-2024` Data Integrity suites) need a `trust-tasks-proof` release
  whose resolver maps the ML-DSA multicodecs and whose proof bounds accept the
  base64url `proofValue` of `mldsa65-*`; TSP needs an `affinidi-tsp` release
  whose resolved VIDs carry an ML-DSA-65 key. Both still verify classical keys
  only.
- The signer's DID document must be hosted (`did:web`, `did:webvh`, …): a
  `did:key` or `did:peer:2` holding an ML-DSA key does not resolve with
  `affinidi-did-common` 0.6.2.
- An ML-DSA-87 signed message is up to about 23 KiB before its body (30 KiB
  inside an encrypted envelope), far inside the default 1 MiB `message_size`.
- Dependency floors: `affinidi-messaging-didcomm` 0.17.2,
  `affinidi-messaging-sdk` 0.54.5, `affinidi-crypto` 0.5.2,
  `affinidi-secrets-resolver` 0.7.2, `affinidi-did-common` 0.6.2,
  `affinidi-data-integrity` 0.10.1.
