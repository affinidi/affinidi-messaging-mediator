### Fixed — mediator-setup prints a grant the VTA accepts

- A full setup printed `--admin-expires 1h` for the setup DID. The VTA replaces
  that DID with the mediator's administrator, and refuses to when the grant has
  only an expiry. It prints `--admin-claim-by 1h` now, and the form for a VTA
  of the Fig release beside it.
- An admin-only setup keeps the setup DID as the mediator's administrator, so
  the printed expiry ended the mediator's access to the VTA an hour later. The
  grant has no time limit now. For a mediator set up that way, grant its
  administrator DID again after the expiry: `pnm acl create --did <did> --role
  admin --contexts <context>`.
