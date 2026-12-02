### Changed — `ERRORS.md` marks codes 91 and 93 as no longer returned

Code 91 (`e.p.message.created_time.missing`) and code 93
(`e.p.protocol.mediator.access_list.limit`) belonged to the retired DIDComm
administration and ACL protocols, and nothing has sent them since. A
`messaging/access-list/update` that would overfill the list is refused with
`messaging/access-list/update:listFull`. The numbers stay reserved.

### Removed — unused internal code and dependencies

- The unused `refresh_vta` helper (the `vta_refresh` task does the periodic
  refresh) and the Redis store's `account_change_type`, superseded by the
  atomic `account_set_role`.
- Two unused `mediator-setup` wizard helpers, and its unused
  `affinidi-did-resolver-cache-sdk`, `reqwest`, `sha256` and `thiserror`
  dependencies.
