### Added — The console shows and toggles each account's `requirePq`

Against a mediator that serves `messaging/account` 0.3 (0.67.0 and later), the
Accounts tab gains a `pq` column while any listed account requires it
(`account/list` 0.3), the Account tab's
settings panel shows it (`account/get` 0.3), and the account editor (`e`) has a
`requirePq` row that saves through `account/update` 0.3. Against an older or
unidentified mediator the console keeps its 0.2 view and offers no row.
`MediatorConsole` adds `serves_require_pq`, `require_pq_of`,
`accounts_require_pq` and `set_require_pq`.

An edit saves `requirePq` on its own: it is sent as `account/update` 0.3 and the
role, flags and limits as 0.2, so the editor refuses an edit changing both
rather than send two requests the mediator could apply only in part.
