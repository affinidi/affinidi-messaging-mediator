### Added — ML-DSA `did:key` and `did:peer` signers resolve

- A signed (JWS) DIDComm message now verifies when its signer is a `did:key`
  (or `did:peer:0`) of an ML-DSA-44, -65 or -87 key, or a `did:peer:2` holding
  one under a signing purpose (`V`, `A`, `I`, `D`). Such a DID resolves
  locally, from the DID itself. Behind the `post-quantum` feature, which is on
  by default and now turns on `affinidi-did-resolver-cache-sdk`'s `ml-dsa`
  feature.
- An ML-DSA `did:key` is 1804, 2678 or 3552 characters. The resolver's
  `max_did_size_in_bytes` (default 1000) does not count an ML-DSA key the DID
  carries, at most `max_did_parts` of them, and still counts every other byte;
  a key of ML-DSA length that does not decode to an ML-DSA key is refused as
  oversized. The limit is unchanged for every other DID.
- Dependency floors: `affinidi-did-resolver-cache-sdk` 0.10.3,
  `affinidi-did-common` 0.6.3, `affinidi-data-integrity` 0.10.2,
  `affinidi-tsp` 0.6.1.
