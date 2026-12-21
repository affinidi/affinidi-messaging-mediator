### Security — Keys from the VTA must match the mediator's own DID document

- Before installing the operating keys a VTA delivers, fetched or read from
  the cache, the mediator now checks that every key derives the public key
  its own published DID document lists under the same id. Another key under
  a published id, or a bundle with no published key at all, refuses startup
  with an error naming the key id (never key material). A cached bundle that
  does not match is refused, not used as a fallback.
- A key whose id the document does not publish is installed and named in the
  log: key changes are make-before-break, so the VTA delivers a new key before
  the document publishes it, and a dropped key can stay while messages sealed
  to it drain.
- `mediator_did` in `mediator.toml` now pins the VTA bundle's DID: when it is
  set, a bundle for any other DID refuses startup. Before, it was ignored in
  VTA mode. Left empty, the bundle's DID is used as before and a warning is
  logged.
- When the mediator's own DID document cannot be resolved at startup, the
  bundle is accepted only if this same bundle (DID and public keys) matched
  the document at an earlier startup; otherwise the mediator refuses to start.
  The fingerprint of the last verified bundle is kept in the secret backend
  under `mediator_vta_verified_bundle` (public keys only). A self-hosted DID
  (`server.did_web_self_hosted`) is checked against the local document, with
  no network fetch.
- The periodic VTA refresh applies the same check: a bundle for another DID,
  with keys that do not match, or that cannot be checked because the DID
  document does not resolve, is not installed. The mediator keeps the keys
  it has, logs an error and counts `vta_refresh_total{result="rejected"}`. A
  loopback refresh no longer writes a rejected bundle to the cache. Before
  refusing, the refresh checks once more against a freshly resolved copy of
  the DID document when the one it used came from the resolver's cache, so a
  key replaced under the same id is not refused for a stale copy.
