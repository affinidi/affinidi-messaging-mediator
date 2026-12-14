### Added — `mediator-setup` can opt a mediator in to hybrid post-quantum DIDComm

- New key suite `ml-kem-768`: `--key-suite ml-kem-768`, or
  `extra_key_suites = ["ml-kem-768"]` under `[identity]` in a recipe. For a
  locally generated did:webvh it mints an ML-KEM-768 key, lists it under
  `keyAgreement` as `#key-6`, and adds `didcomm/v2;env=pq-hybrid` to the
  `accept` list of every `DIDCommMessaging` endpoint. Those are the two things
  a sender checks before it uses the hybrid envelope.
- Without the suite the generated document is unchanged.
- Setup refuses the suite, before touching the secret backend, unless the
  mediator is a did:webvh with DIDComm: did:peer cannot carry an ML-KEM key,
  a VTA-managed DID takes its keys from the VTA's template, and a TSP-only
  build lacks the `post-quantum` feature that loads the key.
