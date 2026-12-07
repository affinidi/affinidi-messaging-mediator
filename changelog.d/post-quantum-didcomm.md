### Added — opt-in hybrid post-quantum DIDComm

- New `post-quantum` feature, on by default. The mediator opens hybrid
  post-quantum envelopes (`ECDH-ES+MLKEM768+A256KW` /
  `ECDH-1PU+MLKEM768+A256KW`, an Affinidi extension of DIDComm v2.1)
  addressed to it, outer and nested layers alike, using the ML-KEM-768 secret
  the envelope names. That secret must be a key of the same DID as the
  envelope's X25519 recipient key.
- Its own messages (`pack_encrypted`) use the hybrid envelope when the DID
  documents opt in: an ML-KEM-768 key in `keyAgreement` plus the
  `didcomm/v2;env=pq-hybrid` accept profile on the `DIDCommMessaging`
  service. Authcrypt needs both the mediator's and the peer's documents to opt
  in; anoncrypt needs the peer's. Everything else is standard DIDComm v2.1,
  byte for byte. A mediator whose DID document advertises neither keeps
  sending and receiving exactly as before.
- Forwarding relays hybrid envelopes unchanged; it needs none of this.
- To opt the mediator in, add an ML-KEM-768 key to its DID document and
  secrets, and the accept profile to its `DIDCommMessaging` service.
- Requires affinidi-messaging-didcomm 0.17.1, affinidi-messaging-sdk 0.54.3,
  affinidi-crypto 0.5.1, affinidi-did-common 0.6.1 and
  affinidi-secrets-resolver 0.7.1.

### Changed — the access-list cap test sends over-cap updates by hand

- SDK 0.54.2 splits an access-list change over 100 entries into several
  updates, so the e2e test of the mediator's 100-entry cap now builds the
  over-cap `messaging/access-list/update` itself. The mediator's behaviour is
  unchanged.
