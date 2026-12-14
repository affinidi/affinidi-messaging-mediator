### Added — ML-KEM-1024 for hybrid post-quantum DIDComm

- New `mediator-setup` key suite `ml-kem-1024`: for a locally generated
  did:webvh it publishes an ML-KEM-1024 key (`#key-7`, the CNSA 2.0
  parameter set) and an ML-KEM-768 key (`#key-6`) for senders without
  ML-KEM-1024, both beside X25519, with `didcomm/v2;env=pq-hybrid` accepted.
  Refused for did:peer, like `ml-kem-768`.
- New `mediator-setup --add-ml-kem --config <mediator.toml>`: appends a
  did:webvh log entry that adds the missing ML-KEM keys to an
  already-provisioned, self-hosted mediator DID, stores their secrets, and
  regenerates `did-web.json` when setup wrote one. Safe to re-run. Restart the mediator afterwards; senders switch once their
  cached DID document expires (300 s by default).
- The mediator opens, packs and forwards `*+MLKEM1024+A256KW` envelopes, and
  prefers ML-KEM-1024 over ML-KEM-768 when a recipient publishes both.
