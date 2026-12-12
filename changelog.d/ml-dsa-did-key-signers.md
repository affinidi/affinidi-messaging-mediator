### Added — ML-DSA `did:key` and `did:peer` signers resolve

- A signed (JWS) DIDComm message now verifies when its signer is a `did:key`
  (or `did:peer:0`) of an ML-DSA-44, -65 or -87 key, or a `did:peer:2` holding
  one under purpose `V`. Such a DID resolves locally, from the DID itself.
  Behind the `post-quantum` feature, which is on by default and now turns on
  `affinidi-did-resolver-cache-sdk`'s `ml-dsa` feature.
- An ML-DSA `did:key` is 1804, 2678 or 3552 characters. The resolver's
  `max_did_size_in_bytes` (default 1000) does not count **one** ML-DSA key the
  DID carries (a `did:key`'s multikey, or the first ML-DSA key under `V` of a
  `did:peer:2`) and still counts every other byte, so a `did:peer:2` with two
  ML-DSA keys, or with one under `A`, `I` or `D`, is refused as oversized
  before it is parsed. The limit is unchanged for every other DID.
- Security: `affinidi-did-resolver-cache-sdk` 0.10.4 fixes a denial of service
  in 0.10.3's `ml-dsa` feature (no mediator release turned it on). 0.10.3
  left up to `max_did_parts` ML-DSA keys of a `did:peer:2` uncounted, and any
  2592 bytes are a valid ML-DSA-87 key, so an unauthenticated sender could
  make the mediator decode and cache an 11-key DID of about 39 KB (a document
  of about 1.8 MB, about 50 ms of decoding) for every distinct DID it sent,
  before any signature was checked. 0.10.4 also bounds the DID document cache
  in bytes (32 MiB by default) as well as entries; see
  `docs/memory-tuning.md`.
- Dependency floors: `affinidi-did-resolver-cache-sdk` 0.10.4,
  `affinidi-did-common` 0.6.3, `affinidi-data-integrity` 0.10.2,
  `affinidi-tsp` 0.6.1.
