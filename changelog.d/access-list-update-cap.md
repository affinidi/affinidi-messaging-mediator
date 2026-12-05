### Changed — `messaging/access-list/update` takes at most 100 entries

- **Behaviour change (R3.6):** one `messaging/access-list/update` may name at
  most 100 entries, `add` and `remove` together. A larger request is refused
  whole with `malformedRequest` (error number 120, HTTP 400) before anything
  is read or written; it is never truncated. The pinned schema has no
  `maxItems` on either list, so the bound is enforced in code, as for
  `messaging/acl/get`. Send a larger change as several updates.
- `MediatorConsole::update_access_list` in `affinidi-messaging-mediator-admin`
  sends a change of more than 100 entries as several updates, in order
  (`clear` with the first, every addition before any removal), and answers
  with their merged result. Each update is atomic; the whole change is not.
  The limit is `ACCESS_LIST_UPDATE_MAX_ENTRIES`.
