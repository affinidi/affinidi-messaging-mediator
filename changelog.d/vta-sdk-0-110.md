### Changed — vta-sdk 0.110: chrono out of the build graph

- The `vta` feature (default-on) and mediator-setup now use `vta-sdk` 0.110
  (`vti-specs` 0.30, `affinidi-vc` 0.4). It stays on the same generation as
  the rest of the workspace: `affinidi-tdk` 0.55, SDK 0.55.1,
  `trust-tasks-rs` 0.46, `affinidi-did-webs` 0.17 and `affinidi-keri-core`
  0.11, each still at one version in the lockfile.
- chrono is no longer built with any feature set: vta-sdk 0.110 and
  `affinidi-vc` 0.4 dropped it, and they were the last path to it.
  `deny.toml` no longer ignores RUSTSEC-2026-0543. Cargo.lock still lists an
  unbuilt chrono entry, because of serde_with's weak optional feature.
  cargo-audit reads the lockfile, so the `auditIgnore` in CI keeps the
  advisory ID for that entry alone.
- mediator-setup's offline bootstrap request validity is a plain
  `std::time::Duration` of 7 days. vta-sdk 0.110's `validity` takes std types,
  so the `DEFAULT_VALIDITY` multiple workaround is gone. The window is
  unchanged.
