### Added — `mediator-setup` can opt a mediator in to hybrid post-quantum DIDComm

- New key suite `ml-kem-768`: `--key-suite ml-kem-768`, or
  `extra_key_suites = ["ml-kem-768"]` under `[identity]` in a recipe. For a
  locally generated did:webvh it mints an ML-KEM-768 key, lists it under
  `keyAgreement` as `#key-6`, and puts `didcomm/v2;env=pq-hybrid` first in the
  `accept` list of every `DIDCommMessaging` endpoint. Those are the two things
  a sender checks before it uses the hybrid envelope.
- Without the suite the generated document is unchanged.
- did:peer cannot carry an ML-KEM key, so the suite is refused there with an
  error. A VTA-managed DID takes its keys from the VTA's template, as before.
- The mediator must be built with its `post-quantum` feature (the default);
  one built without it refuses the hybrid envelopes this document invites.
