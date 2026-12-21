### Fixed — A VTA refresh's new keys reach the mediator's TSP identity

- The mediator's TSP identity (and its DIDComm v1 identity) copied its keys
  when it was first used and kept them until a restart. A VTA refresh
  installed new keys in the secrets resolver, but TSP never used them, so
  after the mediator's DID was raised to `hybrid` a TSP message sealed to its
  new MLKEM768-X25519 key failed with an HPKE tag mismatch, and a self-mediated
  mediator (which boots from its cached keys) could not recover by
  restarting. A refresh that installs keys now drops both identities and the
  mediator's own cached DID document, so the next message derives them again
  from the new keys.
