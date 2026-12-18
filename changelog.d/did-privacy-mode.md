### Added — `security.did_privacy_mode`: DID hashes or DIDs, stated by discovery

- New setting `security.did_privacy_mode` (env `DID_PRIVACY_MODE`), `strict`
  (the default) or `permissive`. It decides what the VID members of the
  `messaging/account/*`, `messaging/acl/get` and `messaging/access-list/*`
  Trust Tasks carry, in requests and responses: the lowercase-hex SHA-256 of
  the DID (`strict`, as before) or the DID itself (`permissive`). A permissive
  mediator keeps the DID of every account and access-list entry beside its
  hash: from login, from the configuration for the mediator and the root
  admin, and from the tasks that add them. The hash stays the storage key in
  both modes.
- The mediator now answers `trust-task-discovery` 0.5 and 0.4. In 0.5 each
  task whose payload carries a messaging `Vid` states its `vidForm`: `sha256`
  or `vid` for the tasks above, as the mode says, and `sha256` in both modes
  for the message, queue and monitor tasks, which also name peers with no
  account here.
- The store records the mode it was last started in. A start in another mode
  on a store with accounts is refused unless `security.did_privacy_mode_change`
  (env `DID_PRIVACY_MODE_CHANGE`) is `strict-to-permissive` or
  `permissive-to-strict`, matching the change. A confirmed change **removes
  every account except the mediator's and the configured root admin's**, with
  their ACLs, access lists, queued messages and DID multiplexing grants, and
  every DID record. See `docs/did-privacy-mode.md` before changing it.

### Changed — a strict mediator refuses a DID where it takes a DID hash

- In `strict` mode (the default), a `did:` value in a VID member of the
  account, ACL and access-list tasks is now refused with `malformedRequest`,
  naming the member. Before, it was taken as a hash and matched nothing (a
  `messaging/access-list/update` stored it as an entry that never matched).
  Hashes, and any other value, are taken as before (R3.6: clients that send a
  DID there now get a refusal instead of an empty result).
