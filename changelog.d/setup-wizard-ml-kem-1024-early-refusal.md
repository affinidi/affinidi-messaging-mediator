### Fixed — the interactive wizard refuses an `ml-kem-1024` conflict when the choice is made

- `--key-suite ml-kem-1024` gets the same early refusal as `ml-kem-768`: the
  wizard offers only did:webvh, keeps DIDComm on, and refuses the VTA intents
  whose DID the VTA holds, before any VTA contact. An explicit
  `--did-method peer` or `--did-method vta` with the suite is refused before
  the wizard opens. The refusal message names both ML-KEM suites.
