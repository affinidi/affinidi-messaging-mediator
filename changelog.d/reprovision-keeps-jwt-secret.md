### Fixed — Re-provisioning a mediator keeps its clients signed in

- `mediator-setup` made a new JWT signing key on every run with
  `jwt_mode = "generate"`, so phase 2 of a sealed handoff that exports a running
  mediator's DID with fresh keys signed every client out. The stored key is now
  kept when the existing `mediator.toml` names the same `mediator_did` and the
  same `[secrets].backend`. A run that changes either, and a stored value that is
  not a usable key or is a published sample key, still get a new one.
- **Behaviour change:** `--force-reprovision` alone no longer rotates the JWT
  key of the same mediator. The new `--rotate-jwt-secret` does; with
  `jwt_mode = "provide"` it is refused, as that key is the operator's own.
