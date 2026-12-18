### Changed — the console saves requirePq with the rest of an account edit

- The TUI's account editor sends `requirePq` together with role, capability
  flag and queue limit changes as one `messaging/account/update` 0.3 request,
  so the mediator applies the whole edit or none of it. It no longer asks for
  `requirePq` to be saved on its own.
- `MediatorConsole::update_account_with_require_pq` sends such an update; the
  same permission checks as `update_account` and `set_require_pq` apply.

### Changed — on the trust-tasks-rs 0.48 generation

- The workspace moves to affinidi-messaging-sdk 0.58.1, affinidi-tdk 0.60,
  trust-tasks-rs 0.48, trust-tasks-proof 0.50 and vta-sdk 0.115 (the release
  with post-quantum client identities and the VTA's `pq` posture).
  affinidi-messaging-didcomm-service (test dependency) moves to 0.46, and the
  mediator's own task types are generated with trust-tasks-build 0.5.
