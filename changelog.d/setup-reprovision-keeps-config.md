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
  `security.admin = "generate"` no longer mints a new did:key over it.
  Only an explicit `security.admin = "import"` with a different DID, or
  `security.admin = "vta"`, changes it (and says so).
- A re-provision no longer regenerates self-signed TLS certificates, Docker
  files or an existing `atm-functions.lua`. An existing config that cannot
  be parsed stops the run before any secret is stored.
- A plain recipe run (no `--bundle`) and the interactive wizard still write
  the whole configuration, as before.
