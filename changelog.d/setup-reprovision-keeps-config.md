### Fixed — mediator-setup re-provisioning keeps the operator's mediator.toml

- Phase 2 of a sealed handoff (`--from <recipe> --bundle … --digest …`) and
  `--setup-key-file` are also how a running mediator is recovered, e.g. after
  its VTA rotated keys. When a `mediator.toml` already exists at the config
  path (`--config`, else `output.config_path`), they now install the secrets
  and update only the fields that follow the new identity: `mediator_did`
  (when it is a `did://` value), `[secrets].backend` and
  `[server].did_web_self_hosted` (when this mediator serves the new DID's
  log). Each change is printed and logged, the old file is backed up as
  `mediator.toml.bak.<UTC timestamp>` first, and nothing is written when
  nothing changed. Previously the file was regenerated from the template,
  resetting `cors_allow_origin`, `mediator_acl_mode`, `global_acl_default`,
  `functions_file`, `did_privacy_mode` and every other operator setting.
- The admin DID of an existing config is kept: the recipe default
  `security.admin = "generate"` no longer mints a new did:key over it. An
  explicit `security.admin = "skip"` is refused while the config names an
  admin (a re-provision never removes one; edit the file to revoke it).
- A re-provision that would replace a `mediator_did` or `[server].admin_did`
  the config already sets with a different DID (a different bundle, or an
  explicit `import` / `vta` admin) is refused before anything is stored,
  unless the run is started with the new `--allow-identity-change` flag.
  Filling an empty field is not a change.
- A re-provision no longer regenerates self-signed TLS certificates, Docker
  files or an existing `atm-functions.lua`. An existing config that cannot
  be parsed stops the run before any secret is stored.
- A plain recipe run (no `--bundle`) and the interactive wizard still write
  the whole configuration, as before.

### Security — mediator-setup refuses an unknown network mode

- An unrecognised `network_mode` reaching the config writer is now an error.
  It used to fall back to an open ACL (`global_acl_default = "ALLOW_ALL"`);
  the recipe loader already refused one, so only a code path bypassing it
  could reach this.
- The re-provision change log redacts `[server].did_web_self_hosted`, as it
  does the secrets backend URL.
