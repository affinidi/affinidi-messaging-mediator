# DID privacy mode

`security.did_privacy_mode` decides whether this mediator works with DID hashes
or DIDs in its account and access-list Trust Tasks, and so whether it keeps the
DID behind each account and access-list entry.

| | `strict` (the default) | `permissive` |
|---|---|---|
| VID members of the account, ACL and access-list tasks, in and out | the lowercase-hex SHA-256 of the DID | the DID |
| `vidForm` in `trust-task-discovery/0.5` | `sha256` | `vid` |
| A value in the other form | refused, `malformedRequest` | refused, `malformedRequest` |
| An account or access-list entry holds | its hash | its hash and its DID |

**Changing the mode of a mediator that has accounts removes them.** Every
account except the mediator's own and the configured root admin's goes, with
its access list and queued messages. The mediator refuses to start in a new
mode unless the change is confirmed. See [Changing the mode](#changing-the-mode).

---

## 1. What changes form

The hash is the storage key in both modes: accounts, sessions, ACLs, access
lists, queues and routing are keyed by `did_hash(did)`, the SHA-256 of the DID
with a did:scid `?src=` locator removed. Only what the Trust Tasks carry
changes. In permissive mode the mediator hashes each DID it receives, runs the
task on the hash, and puts the DID back in the response.

These tasks follow the mode, in every version served (`messaging/account`
0.1 to 0.3; 0.3's `requirePq` is reported the same in both modes):

| Task | VID members |
|---|---|
| `messaging/account/get`, `account/update` | `did`; response `account.did` |
| `messaging/account/add` | `did`; response `account.did` |
| `messaging/account/list` | response `accounts[].did` |
| `messaging/account/remove` | `did`; response `did` |
| `messaging/acl/get` | `dids[]`; response `entries[].did`, `unknown[]` |
| `messaging/access-list/update` | `did`, `add[]`, `remove[]`; response `did`, `added[]`, `removed[]` |
| `messaging/access-list/list` | `did`, `entries[]`; response `did`, `entries[]` |

These carry hashes in **both** modes, and discovery says `sha256` for them:
`messaging/message/list`, `message/get`, `message/delete`, `queue/list`,
`queue/status`, `queue/purge`, `monitor/subscribe` (0.1 to 0.3). They also name peers that
have no account here (a message's sender, a queue's peer), whose DIDs the
mediator never holds.

A client should read `vidForm` from discovery before it sends any of these
tasks, and send and expect that form only. Clients that read `did` as a hash
(the admin client, the console) keep working against strict mediators; each
needs to read `vidForm` before it talks to a permissive one.

In permissive mode the DID returned is the account form: a did:scid comes back
without the `?src=` it was sent with.

## 2. What each mode keeps, and what it promises

### `strict`

No account, access-list entry or audit record holds a DID. A client names an
account by its hash, and the mediator cannot turn a hash back into a DID.

### `permissive`

Every account and access-list entry holds its DID, from:

| Account or entry | When its DID is recorded |
|---|---|
| The mediator's own account, the configured root admin | At every start, from `mediator_did` and `admin_did` |
| An account that logs in (`/authenticate`, `/tsp/authenticate`) | At login, before tokens are issued |
| A DIDComm v1 mediation client | When it registers |
| An account added with `messaging/account/add` | When the task succeeds |
| An entry added with `messaging/access-list/update` | When the task succeeds |

A DID is recorded only for what the task created. A DID that a read
(`account/get`, `acl/get`, `access-list/list`) only asks about is not stored.

A DID is recorded once per hash, shared by the account and every access-list
entry that names it. So **removing an account keeps its DID record**: other
accounts' access lists may still name it, and must still answer with the DID.
Every DID record a permissive mediator has made stays until the next mode
change, which removes them all.

The operator of a permissive mediator holds the DID of every account and every
access-list entry it serves. That can be personal data. Before you choose it,
decide how long you keep it, who can read the store and its backups, and check
it against the law that applies to you.

### In both modes

Some records hold a DID in either mode, because the mediator cannot work
without it. A strict mediator does not promise more than this:

- **Sessions** hold the DID that authenticated, until the session expires
  (`jwt_refresh_expiry`, 24 hours by default).
- **did:scid source records** hold the did:scid of each such account, the
  version floor VTI-KEY-162 requires. They go with the account.
- **DID multiplexing grants** hold the member's and the principal's DIDs.
  They go with either account.
- **Queued messages** keep their envelopes, whose key IDs name the sender's and
  recipient's DIDs, until they are delivered or expire.
- **The log** names the root admin's DID at every start.

Audit entries name the actor and the target account by hash, in both modes.

## 3. Choosing the mode

Set it in `[security]` of `conf/mediator.toml`, or with the environment:

```toml
[security]
did_privacy_mode = "strict"        # env DID_PRIVACY_MODE
did_privacy_mode_change = ""       # env DID_PRIVACY_MODE_CHANGE
```

A value that is not `strict` or `permissive` stops the mediator at start. The
mode is read at start only: `config/patch` and `config/reload` cannot change
it.

**A new store** (none, or one with no account but the mediator's and the root
admin's) takes the configured mode as it is. Choose the mode before the
mediator serves anyone.

**A store from before this setting** is in strict mode.

The store records the mode it was last started in (`DID_PRIVACY_MODE` in Redis,
in Fjall's globals). Every start compares it with the configured mode.

## 4. Changing the mode

A change is all or nothing. Nothing kept under one mode carries into the
other: a strict mediator never learns the DIDs of the accounts it held as
hashes, and a permissive one going back to strict keeps no DID.

### What a change removes

- Every account except the mediator's own and the configured root admin's.
  Admin accounts, a root admin or mediator account left from an earlier
  `admin_did` or mediator DID, and every standard account go.
- With each: its ACLs, access list, inbox and outbox (queued messages are
  discarded), counters, activity, wake record, did:scid source record and
  DID multiplexing grants.
- The access lists of the mediator's and the root admin's accounts.
- Every DID record.

### What it keeps

- The mediator's and the root admin's accounts, with their role and ACLs.
  The root admin can log in straight away: its DID is in the configuration,
  and login works by hash in both modes.
- Messages queued for forwarding to other mediators.
- The audit log, the configuration overrides and the did:scid records of the
  two privileged accounts.

### What the accounts see

Every other client's session stops working, and its queued messages are gone.

- `explicit_deny`: a client registers again at its next login, with
  `global_acl_default`. ACLs, access lists and limits set for it before are
  gone.
- `explicit_allow`: a client cannot log in until an admin adds it again with
  `messaging/account/add`, and its access list is rebuilt with
  `messaging/access-list/update`. In permissive mode, add them by DID. Keep the
  list of DIDs you need before the change: a strict mediator cannot give it to
  you.

### Runbook

1. **Prepare.** For `explicit_allow`, have the DIDs of the accounts and entries
   to re-add, and their ACLs. Tell clients that their queued messages will be
   lost; let them collect them first if they can.
2. **Back up the store.** A change cannot be undone. Restoring the backup with
   the old mode is the only way back.
3. **Stop every mediator instance on the store.** An instance still running in
   the old mode keeps serving the old accounts while they are removed, and
   refuses to start again afterwards. **Never set the confirmation on a
   deployment with several replicas**: two instances changing the mode at the
   same time can remove accounts that clients created through the first one
   to finish.
4. **Start one instance** with the new mode and the confirmation:

   ```bash
   DID_PRIVACY_MODE=permissive DID_PRIVACY_MODE_CHANGE=strict-to-permissive mediator
   ```

   The confirmation names the change: `strict-to-permissive` or
   `permissive-to-strict`. The log shows
   `Changing the DID privacy mode`, then
   `DID privacy mode changed` with `accounts_removed` and
   `did_records_removed`.
5. **Remove `did_privacy_mode_change`** from that instance's configuration.
   Left set, it does nothing while the mode is unchanged (a warning says so),
   but a later change must be confirmed afresh.
6. **Start the other instances** with the new mode and no confirmation.
7. **Re-add** the `explicit_allow` accounts and access-list entries.

### If a change stops part-way

The store records the new mode only once everything is removed. A start that
fails during a change leaves the old mode recorded: start it again with the
same setting and confirmation, and it carries on with the accounts still
listed. On Redis, a failure to delete an account's did:scid record, wake
record or counters is logged as a warning (`account … removed, but not its
…`) rather than stopping the change; check the log for these and remove
those records by hand.

## 5. Refused starts

| Log | Cause | Fix |
|---|---|---|
| `security.did_privacy_mode is "X", but this store was last started in "Y"` | The mode differs from the store's, without a confirmation, or with one for the other direction | Set `did_privacy_mode` back to `Y` to keep the accounts, or follow the runbook |
| `security.did_privacy_mode must be "strict" or "permissive"` | A typo | Fix the value |
| `security.did_privacy_mode_change must be empty, "strict-to-permissive" or "permissive-to-strict"` | A typo | Fix the value |
| `the store records an unknown did_privacy_mode` | The store's record was changed by hand | Restore it, or the store |

## 6. Implementation notes

- `src/did_privacy.rs`: the start-time check and the change, and the DID
  recorded at login.
- `src/messages/protocols/trust_tasks/vid_form.rs`: which members change form,
  the check and translation around each task, and each task's `vidForm`.
- `src/messages/protocols/trust_tasks/discovery.rs`: `trust-task-discovery`
  0.5 (with `vidForm`) and 0.4.
- Store: `AuxiliaryStore::did_record_set` / `did_records_get` /
  `did_records_clear` and `did_privacy_mode_get` / `did_privacy_mode_set`,
  on Redis (`DID_RECORDS`, `DID_PRIVACY_MODE`), Fjall (`globals`) and memory.
  `account_remove` leaves the record; `did_records_clear` empties them all.
