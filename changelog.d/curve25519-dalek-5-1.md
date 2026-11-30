### Security — curve25519-dalek 5.1.0 (RUSTSEC-2026-0620)

- The lockfile moves `curve25519-dalek` 5.0.0 → 5.1.0, which fixes a scalar
  multiplication bug in its AVX-512 backend (RUSTSEC-2026-0620). It is reached
  through `ed25519-dalek`, `x25519-dalek`, `hpke` and `vta-sdk`. No
  requirement changes.
