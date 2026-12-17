### Added — the TSP MLKEM768-X25519 key from a VTA bundle

- With the `vta` feature, an operating secret of key type `mlkem768x25519`
  (vta-sdk 0.112) is loaded from its 32-byte seed, chosen by its key type and
  never by its multibase prefix. A build without `post-quantum` skips it with
  a warning. The operational ML-DSA-65 key loads as before, from its seed
  multicodec.
- Requires vta-sdk 0.112.
