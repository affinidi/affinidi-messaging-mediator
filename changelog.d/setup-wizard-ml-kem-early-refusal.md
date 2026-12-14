### Fixed — the interactive wizard refuses an `ml-kem-768` conflict when the choice is made

- With `--key-suite ml-kem-768`, the wizard now offers only the choices that
  keep the key: the DID step lists did:webvh only, DIDComm cannot be turned
  off, and the VTA step refuses "Full setup" and "Offline export" (whose DID
  the VTA holds) with a notice, before any VTA contact. Before, the conflict
  surfaced only after the wizard, at generation.
- An explicit `--did-method peer` or `--did-method vta` with the suite is
  refused before the wizard opens.
