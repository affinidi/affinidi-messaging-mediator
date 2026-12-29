### Fixed — A mediator no longer dials itself when its VTA names it for TSP

- A VTA names the mediator it is reached through once for TSP and once for
  DIDComm. The checks for a VTA that is reached through this very mediator, at
  boot and on each key refresh, compared only the DIDComm one, while the VTA SDK
  tries TSP first. With TSP through this mediator, a boot waited for a call to
  itself, and with a cached bundle past its TTL the mediator did not start
  instead of booting from the expired entry; each refresh that could not use the
  VTA's local queue opened a connection back into the mediator. Both checks now
  compare every transport.
- Only the transports that lead back here are left out. When the VTA names
  another mediator for the other transport, the keys are fetched through that
  one, at boot and on refresh; before, a VTA with DIDComm through this mediator
  was asked over REST only, which it refuses. If the VTA does not answer there
  either, the mediator boots from the cached entry, also an expired one; if it
  answers with a refusal or another error, an expired entry is not used.
- Its own DID is also recognised with a fragment or query, and a did:webvh by
  its did:scid and did:web forms. Without a cached entry it comes from
  `mediator.toml`.
- While the VTA's DID does not resolve, a boot or refresh uses REST only and no
  mediator, as one of them could be this one.
- The error when the VTA gives no keys and there is no usable cache names the
  ways out again: restore connectivity, or re-run the setup wizard.
