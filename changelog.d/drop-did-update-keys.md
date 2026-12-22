### Fixed — the mediator no longer keeps a DID update key sent by its VTA

- A VTA could include the pre-rotation key of the mediator's `did:webvh` with
  its operating keys. That key authorizes updates of the DID, which the
  mediator never makes. It is no longer installed at boot or on refresh, nor
  written to the cached bundle in the secret backend; a copy already cached is
  replaced at the next successful refresh.
