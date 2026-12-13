### Changed — vta-sdk 0.109: one TDK generation in the graph

- The `vta` feature (default-on) and mediator-setup now use `vta-sdk` 0.109
  (`vti-specs` 0.29, `vti-specs-vtn` 0.6.2), which is on the same chrono-free
  generation as the rest of the workspace: SDK 0.55.1, `trust-tasks-rs` 0.46,
  `affinidi-data-integrity` 0.11 and `affinidi-did-resolver-cache-sdk` 0.11.
  vta-sdk 0.107 brought a second copy of the affinidi-tdk 0.53 / SDK 0.54 /
  trust-tasks-rs 0.45 line in; that copy, and its eleven entries in
  `scripts/version-duplicates-allow.txt`, are gone.
- The lockfile takes `affinidi-did-resolver-cache-sdk` 0.11.1, which brings
  `affinidi-did-webs` 0.17, `affinidi-keri-core` / `affinidi-keri-crypto` 0.11
  and `did-scid` 0.8, each at one version. `affinidi-tdk` stays on 0.55.
