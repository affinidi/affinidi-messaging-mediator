### Fixed — The VTA loopback refresh survives a new VTA credential

- The loopback refresh of a self-mediated VTA reads the VTA's reply from the
  queue of the mediator's VTA credential, a `did:key`. A credential that has
  never connected to the mediator has no account there, so after a
  re-provision (`vta contexts reprovision`, `mediator-setup` sealed export) or
  an admin-credential rotation (`rotate-admin`) the loopback stopped applying:
  every tick fell back to the REST refresh, which a self-mediated VTA cannot
  serve ("VTA URL not found in credential or url_override"), and the mediator
  ran on its cached bundle.
- The mediator now creates the account for its own credential when it is
  missing and the loopback applies (the VTA routes through this mediator and
  holds an account here). The account receives messages, delivered directly or
  forwarded, from the VTA only: an allowlist naming the VTA, no `LOCAL`, no
  sending, relaying, invites or anonymous messages, and no self-management. It
  does not take `global_acl_default` and works under either
  `mediator_acl_mode`. It is logged once at INFO when created. An account the
  credential already holds is never changed, even one whose ACLs match: when
  it does not admit the VTA, the loopback reports itself unavailable and the
  warning names the fix (an admin adds the VTA's DID to its access list).
- The check runs on every refresh against the credential in use, so a
  rotated credential gets its account on the next tick.
- When the VTA routes through this mediator and the loopback still does not
  apply, the refresh now says why at WARN (the reason and the fix) instead of
  at DEBUG.
