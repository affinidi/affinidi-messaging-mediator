# Affinidi Messaging Mediator - DIDComm Protocol Messages

The DIDComm v2 messages the mediator handles, with their request and response
formats. The advertised set is `ADVERTISED_PROTOCOLS` in
`src/messages/protocols/discover_features.rs`. DIDComm v1 mediation (built with
`--features didcomm-v1`) is covered in
[`mediation-and-routing.md`](./mediation-and-routing.md).

Messages are packed (encrypted) before transmission. Common headers are `id`,
`type`, `from`, `to`, `created_time` and `expires_time`. A message whose
`expires_time` has passed is refused with `message.expired`. Error codes are
listed in [`ERRORS.md`](../ERRORS.md).

Authentication (`https://affinidi.com/atm/1.0/authenticate`) and out-of-band
invitations run over the REST endpoints, not as DIDComm messages to the
mediator.

### Signed messages

A signed (JWS) message, on its own or inside an encrypted envelope, is verified
under the signer's key from their DID document's `authentication` keys:

| Signer key in the DID document | JWS `alg` |
|---|---|
| Ed25519 (Multikey `0xed`, or `OKP` / `Ed25519` JWK) | `EdDSA` or `Ed25519` |
| P-256 (Multikey `0x1200`, or `EC` / `P-256` JWK) | `ES256` |
| secp256k1 (Multikey `0xe7`, or `EC` / `secp256k1` JWK) | `ES256K` |
| ML-DSA-44 / -65 / -87 (Multikey `0x1210` / `0x1211` / `0x1212`, or an RFC 9964 `AKP` JWK) | `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` |

An ML-DSA key decides its own parameter set: the header's `alg` must name it,
and a header naming another parameter set or a classical `alg` is refused, so
a header cannot choose the algorithm a key is checked under. Any other `alg`,
`none` included, is refused before the signer's DID is resolved. ML-DSA needs
the `post-quantum` feature (on by default). The mediator's own keys are
unchanged: Ed25519 for signing, X25519 for key agreement.

ML-DSA signatures and keys are large: an ML-DSA-87 signature is 4627 bytes and
its public key 2592. A signed message is still far inside the default
`message_size` (1 MiB): an ML-DSA-87 JWS is under 8 KiB with a short `kid`, and
about 23 KiB with a `kid` as long as a `did:key` holding the key (about 30 KiB
once base64url-encoded inside an encrypted envelope). A deployment that lowers
`message_size` should keep it well above that, plus the message body.

The signer's DID may be hosted (`did:web`, `did:webvh`, …) or carry the key
itself: a `did:key` (or `did:peer:0`) of an ML-DSA key, or a `did:peer:2` with
one under purpose `V`, resolves locally. Such a DID is 1804, 2678 or 3552 bytes
as a `did:key` for ML-DSA-44, -65 and -87. The mediator's resolver accepts a DID
of up to 4096 counted bytes: it leaves **one** ML-DSA key uncounted, and one
key-encapsulation key of a `did:peer:2`, and counts every other byte. That
admits a client with an ML-KEM-1024 key for DIDComm and an `MLKEM768-X25519` key
for TSP. A longer DID is refused as oversized before it is parsed, and a key of
ML-DSA length that does not decode to an ML-DSA key is refused too.

Trust Task proofs (`proof` on a Trust Task, `messaging/mux/*` statements) and
TSP signatures are still verified with classical keys only; see the changelog.

---

## 1. Trust Ping 2.0

Simple protocol to verify connectivity and that the mediator is responsive.

### Ping Request

| Field         | Value                                     |
| ------------- | ----------------------------------------- |
| **Type URI**  | `https://didcomm.org/trust-ping/2.0/ping` |
| **Direction** | Client -> Mediator                        |

**Body:**

```json
{
  "response_requested": true
}
```

| Field                | Type   | Required | Description                                                                                                |
| -------------------- | ------ | -------- | ---------------------------------------------------------------------------------------------------------- |
| `response_requested` | `bool` | No       | If `true` (default), the mediator sends a ping response back. If `false`, the mediator processes silently: over REST `/inbound` answers `200` with `data: "Empty"`, over a WebSocket nothing is sent. A ping asking for a response must carry a `from` header, else `message.anonymous`. |

The ping must be addressed (`to`) to the mediator's DID, else `message.to`.

### Ping Response

| Field         | Value                                              |
| ------------- | -------------------------------------------------- |
| **Type URI**  | `https://didcomm.org/trust-ping/2.0/ping-response` |
| **Direction** | Mediator -> Client                                 |

Mediators before this release answered with the request type
(`…/trust-ping/2.0/ping`); a client that matches the answer by type should
accept both while it may talk to an older mediator.

Only sent when `response_requested` is `true`.

**Headers:**

- `thid` is set to the original ping message `id`
- `from` and `to` are swapped from the original message

**Body:**

```json
{}
```

---

## 2. Routing / Forward 2.0

Routes an encrypted DIDComm message to a recipient through the mediator.

### Forward Request

| Field         | Value                                     |
| ------------- | ----------------------------------------- |
| **Type URI**  | `https://didcomm.org/routing/2.0/forward` |
| **Direction** | Client -> Mediator                        |

**Body:**

```json
{
  "next": "did:example:recipient123"
}
```

| Field  | Type     | Required | Description                            |
| ------ | -------- | -------- | -------------------------------------- |
| `next` | `string` | Yes      | DID of the next hop / final recipient. Missing → `protocol.forwarding.next.missing`. |

**Extra Headers (optional):**

| Header        | Type   | Description |
| ------------- | ------ | ----------- |
| `ephemeral`   | `bool` | If `true`, the message is never stored or relayed. It is pushed only to a recipient that is live-connected right now; a recipient that is not is answered `delivery.not_live` (99), and the message is not queued. |
| `delay_milli` | `i64`  | Delay in milliseconds before the forwarding processor relays the message to a **remote** next hop; local delivery is immediate. A whole number from `0` to `processors.forwarding.future_time_limit` × 1000. Anything else — negative, fractional, not a number, past the limit — is refused (`protocol.forwarding.delay_milli`). |

`hop_count` on a forward is not read: a sender could set it low to defeat loop
detection. Only the count an authenticated peer mediator carries on a
re-wrap layer is used (see [`multi-mediator.md`](./multi-mediator.md)).

**Attachments:**

A forward carries exactly one attachment: the packed message for `next`, as
`base64` or inline `json`. A forward with more than one is refused
(`protocol.forwarding.attachments.too_many`), as is one with none
(`protocol.forwarding.attachments.missing`). JWS-signed JSON and linked
attachments are refused.

### Response

No DIDComm response message is generated. The mediator stores the message
locally or queues it for a remote mediator. The ACL checks it applies are in
[`acls.md` §6](./acls.md#forwarding); relay between mediators is in
[`multi-mediator.md`](./multi-mediator.md).

---

## 3. Message Pickup 3.0

Protocol for clients to retrieve queued messages from the mediator.

Every Message Pickup 3.0 request must:

- be addressed (`to`) to the mediator's DID;
- carry a `from` header (anonymous requests get `message.anonymous`);
- include the extra header `"return_route": "all"` (else `protocol.pickup.return_route`).

A request acts on the authenticated session's own inbox. On a mux connection
(`affinidi-mux`) it may also act for a member that granted the principal
`pickup` (status, delivery) or `delete` (messages-received); any other
`recipient_did` that differs from the session DID is refused. A status reply's
`recipient_did` names the account it reports on.

Whatever a reply hands over is recorded — stamped delivered, reported as a
`delivered` monitor event — only once the reply has been packed and handed to
the transport: the REST response body written, or the live stream's push
accepted. A reply that never gets that far records nothing, and its messages
stay queued.

Message IDs in this protocol are the mediator's stored message IDs (SHA-256
hashes), as returned in the delivery attachment IDs — not the `id` header of
the original message.

### 3.1 Status Request

Request the current mailbox status for a DID.

| Field         | Value                                                  |
| ------------- | ------------------------------------------------------ |
| **Type URI**  | `https://didcomm.org/messagepickup/3.0/status-request` |
| **Direction** | Client -> Mediator                                     |

**Body:**

```json
{
  "recipient_did": "did:example:alice"
}
```

| Field           | Type     | Required | Description                                                            |
| --------------- | -------- | -------- | ---------------------------------------------------------------------- |
| `recipient_did` | `string` | No       | The session DID, or a mux member with `pickup`. Defaults to the session DID. |

### 3.2 Status Response

| Field         | Value                                          |
| ------------- | ---------------------------------------------- |
| **Type URI**  | `https://didcomm.org/messagepickup/3.0/status` |
| **Direction** | Mediator -> Client                             |

**Body:**

```json
{
  "recipient_did": "did:example:alice",
  "message_count": 5,
  "longest_waited_seconds": 3600,
  "newest_received_time": 1700000000,
  "oldest_received_time": 1699996400,
  "total_bytes": 10240,
  "live_delivery": false
}
```

| Field                    | Type     | Required | Description                                                         |
| ------------------------ | -------- | -------- | ------------------------------------------------------------------- |
| `recipient_did`          | `string` | Yes      | The DID this status applies to.                                     |
| `message_count`          | `u32`    | Yes      | Number of messages waiting.                                         |
| `longest_waited_seconds` | `u64`    | No       | Seconds the oldest message has been queued. Omitted if no messages. |
| `newest_received_time`   | `u64`    | No       | Unix timestamp of the newest message. Omitted if no messages.       |
| `oldest_received_time`   | `u64`    | No       | Unix timestamp of the oldest message. Omitted if no messages.       |
| `total_bytes`            | `u64`    | Yes      | Total size of all queued messages in bytes.                         |
| `live_delivery`          | `bool`   | Yes      | Whether live delivery (WebSocket streaming) is currently enabled.   |

### 3.3 Live Delivery Change

Toggle real-time message delivery via WebSocket.

| Field         | Value                                                        |
| ------------- | ------------------------------------------------------------ |
| **Type URI**  | `https://didcomm.org/messagepickup/3.0/live-delivery-change` |
| **Direction** | Client -> Mediator                                           |

**Body:**

```json
{
  "live_delivery": true
}
```

| Field           | Type   | Required | Description                                                                                       |
| --------------- | ------ | -------- | ------------------------------------------------------------------------------------------------- |
| `live_delivery` | `bool` | Yes      | `true` to enable live delivery, `false` to disable.                                               |
| `redeliver`     | `bool` | No       | Mediator extension, default `false`. With `live_delivery: true`, also redeliver the stored inbox. |

**Response:** Returns a **Status Response** message (type `status`) with the updated `live_delivery` value. On a mediator without streaming, turning live delivery on is refused (`protocol.pickup.live_streaming`, 501) rather than answered with a status claiming it is on.

**Stored messages.** When live delivery turns *on* (from off, or on a new
socket), the mediator also pushes the socket every message already waiting in
the inbox: a message that arrived before live delivery was on was stored and
never pushed. A `live_delivery: true` on a socket that is already live changes
nothing and pushes nothing, so a client may repeat it (the SDK's receive-leg
probe does).

**Asking for the inbox again (`redeliver`).** A client whose socket is already
live, told by the mediator's resync `status` (an unthreaded `status` with a
`message_count`) that a live push was missed, sends
`{"live_delivery": true, "redeliver": true}` to have the stored inbox pushed
again, without turning live delivery off and on (which leaves it off if the
second request fails). The redelivery:

- goes only to the asking session's own socket, from its own inbox;
- is the same drain as on activation: at least once, fetched without deleting,
  at most 1000 messages, paced to the socket. The client deletes what it has
  processed as usual; a message it already had, but had not yet deleted,
  arrives again with the same id;
- is refused, silently, within 5 s of the socket's last redelivery (its
  activation included) and while a redelivery for the DID is still running.
  The `status` reply is sent either way, with the inbox count; a client that
  still sees messages waiting asks again after 5 s.

On a socket that was not live, `redeliver` adds nothing: turning live delivery
on redelivers anyway. With `live_delivery: false` it is ignored. A mediator
older than this field ignores it (unknown body fields are ignored), so a client
can send it unconditionally. It is not part of Message Pickup 3.0, whose spec
leaves queued messages to `delivery-request`.

### 3.4 Delivery Request

Request retrieval of queued messages.

| Field         | Value                                                    |
| ------------- | -------------------------------------------------------- |
| **Type URI**  | `https://didcomm.org/messagepickup/3.0/delivery-request` |
| **Direction** | Client -> Mediator                                       |

**Body:**

```json
{
  "recipient_did": "did:example:alice",
  "limit": 10
}
```

| Field           | Type     | Required | Description                                                          |
| --------------- | -------- | -------- | -------------------------------------------------------------------- |
| `recipient_did` | `string` | Yes      | The session DID, or a mux member with `pickup`.                      |
| `limit`         | `usize`  | Yes      | Number of messages to retrieve. Must be between 1 and 100 inclusive. |

### 3.5 Delivery Response

| Field         | Value                                            |
| ------------- | ------------------------------------------------ |
| **Type URI**  | `https://didcomm.org/messagepickup/3.0/delivery` |
| **Direction** | Mediator -> Client                               |

If messages exist, each one is an attachment: the stored packed message,
base64url-encoded without padding, with the attachment `id` set to its message
ID. One delivery carries at most four `limits.message_size` of stored bodies
(always at least one message); the rest stay queued for the next request.

If no messages are available, a **Status Response** is returned instead.

**Body:**

```json
{
  "recipient_did": "did:example:alice"
}
```

### 3.6 Messages Received (Acknowledgement/Delete)

Acknowledge receipt and delete messages from the mediator.

| Field         | Value                                                     |
| ------------- | --------------------------------------------------------- |
| **Type URI**  | `https://didcomm.org/messagepickup/3.0/messages-received` |
| **Direction** | Client -> Mediator                                        |

**Body:**

```json
{
  "message_id_list": ["abc123sha256hash...", "def456sha256hash..."]
}
```

| Field             | Type       | Required | Description                                             |
| ----------------- | ---------- | -------- | ------------------------------------------------------- |
| `message_id_list` | `string[]` | Yes      | Message IDs to delete, at most 100 (else `protocol.pickup.messages_received.limit`). IDs not found in the caller's inbox (or a mux member's with `delete`) are skipped. |

**Response:** Returns a **Status Response** message reflecting the updated queue state: the mux member's, when every acknowledged message was that member's, else the session's own.

---

## 4. Administration: Trust Tasks

The mediator is administered, and an account manages itself, through the
`messaging/*`, `audit/*` and `config/*` [Trust Tasks](https://trusttasks.org),
not through bespoke DIDComm protocols. Over DIDComm a Trust Task document rides
the Trust Tasks binding envelope; the same documents are carried over TSP.

| Field         | Value                                                  |
| ------------- | ------------------------------------------------------ |
| **Type URI**  | `https://trusttasks.org/binding/didcomm/0.1/envelope`  |
| **Direction** | Client <-> Mediator                                    |
| **Body**      | The complete Trust Task document (request or response) |

The SDK sends every one of them through `atm.trust_tasks()`.

| Area         | Trust Tasks                                                                                                        |
| ------------ | ------------------------------------------------------------------------------------------------------------------ |
| Accounts     | `messaging/account/{get,list,add,update,remove}` (`update` changes the role, the ACL and the queue limits)          |
| ACLs         | `messaging/acl/get`, `messaging/access-list/{list,update}`                                                         |
| Queues       | `messaging/queue/{status,list,purge}`, `messaging/message/{list,get,status,delete}`                                |
| Operations   | `messaging/ping`, `messaging/stats/show`, `messaging/monitor/{subscribe,unsubscribe}`                              |
| Mediator     | `audit/list`, `config/{show,patch,reload}`                                                                          |
| DID mux      | `messaging/mux/{grant,list,update,revoke,revoke-all,attach,detach,ack,connections}`, `messaging/mux/{admin-list,admin-revoke,admin-revoke-all}` |
| Wake         | `messaging/wake/set` (an account's own push gateway handle), `messaging/wake/request` (any sender with queued mail) |

`messaging/wake/request` is the one task a sender with **no account** here may
send the mediator: it usually arrives relayed by the sender's own mediator.
It needs an authenticated envelope and a proof made for `authentication`, never
creates an account, and is answered `{}` whatever the mediator decided. The
mediator rings only for fresh, undelivered mail that sender queued for an
offline account that set a handle, at most once per message, within the
`[processors.wake]` limits; it rings the gateway as itself with `push/wake/0.2`
over DIDComm. Outcomes are counted in `wake_requests_total{outcome}` and
`wake_rings_total{outcome}`.

The former `https://didcomm.org/mediator/1.0/*` admin, account and ACL
protocols are not served; a message of those types is refused as unknown.

---

## 5. Discover Features 2.0

| Field         | Value                                               |
| ------------- | --------------------------------------------------- |
| **Type URI**  | `https://didcomm.org/discover-features/2.0/queries` |
| **Direction** | Client -> Mediator                                  |

The mediator answers with a `https://didcomm.org/discover-features/2.0/disclose`
message drawn from `ADVERTISED_PROTOCOLS`. The query must carry a `from`
header. The mediator does not accept incoming `disclose` messages.

---

## 6. Problem Report 2.0

Error reporting protocol. The mediator generates problem reports for errors but does **not** accept incoming problem reports.

| Field         | Value                                                   |
| ------------- | ------------------------------------------------------- |
| **Type URI**  | `https://didcomm.org/report-problem/2.0/problem-report` |
| **Direction** | Mediator -> Client (outbound only)                      |

**Body:**

```json
{
  "code": "e.p.message.expired",
  "comment": "Message {1} has expired after {2} seconds",
  "args": ["msg-abc123", "300"],
  "escalate_to": "mailto:admin@example.com"
}
```

| Field         | Type       | Required | Description                                                                |
| ------------- | ---------- | -------- | -------------------------------------------------------------------------- |
| `code`        | `string`   | Yes      | Error code in format `{sorter}.{scope}.{descriptor}`.                      |
| `comment`     | `string`   | Yes      | Human-readable message. Use `{1}`, `{2}`, etc. as placeholders for `args`. |
| `args`        | `string[]` | No       | Substitution arguments for placeholders in `comment`. Omitted if empty.    |
| `escalate_to` | `string`   | No       | URI for escalation (e.g., `mailto:` or support URL). Omitted if not set.   |

### Code Format: `{sorter}.{scope}.{descriptor}`

**Sorter values:**

| Sorter  | Code | Description                           |
| ------- | ---- | ------------------------------------- |
| Error   | `e`  | Clear failure to achieve goal.        |
| Warning | `w`  | May be a problem -- receiver decides. |

**Scope values:**

| Scope    | Code       | Description           |
| -------- | ---------- | --------------------- |
| Protocol | `p`        | Protocol-level issue. |
| Message  | `m`        | Message-level issue.  |
| Other    | `{custom}` | Custom scope string.  |

---

## Appendix A: ACL reference

The ACL bit layout and the ruleset strings used in `global_acl_default` are
documented once, in [`acls.md` §5](./acls.md#5-the-permission-bits) and
[`acls.md` §3](./acls.md#ruleset-syntax).

---

## Appendix B: Message Type URI Summary

| Protocol              | Message Type URI                                             | Direction          |
| --------------------- | ------------------------------------------------------------ | ------------------ |
| Trust Ping 2.0        | `https://didcomm.org/trust-ping/2.0/ping`                    | Request            |
| Trust Ping 2.0        | `https://didcomm.org/trust-ping/2.0/ping-response`           | Response           |
| Routing 2.0           | `https://didcomm.org/routing/2.0/forward`                    | Request only       |
| Message Pickup 3.0    | `https://didcomm.org/messagepickup/3.0/status-request`       | Request            |
| Message Pickup 3.0    | `https://didcomm.org/messagepickup/3.0/status`               | Response           |
| Message Pickup 3.0    | `https://didcomm.org/messagepickup/3.0/live-delivery-change` | Request            |
| Message Pickup 3.0    | `https://didcomm.org/messagepickup/3.0/delivery-request`     | Request            |
| Message Pickup 3.0    | `https://didcomm.org/messagepickup/3.0/delivery`             | Response           |
| Message Pickup 3.0    | `https://didcomm.org/messagepickup/3.0/messages-received`    | Request            |
| Discover Features 2.0 | `https://didcomm.org/discover-features/2.0/queries`          | Request            |
| Discover Features 2.0 | `https://didcomm.org/discover-features/2.0/disclose`         | Response           |
| Trust Tasks 0.1       | `https://trusttasks.org/binding/didcomm/0.1/envelope`        | Request & Response |
| Problem Report 2.0    | `https://didcomm.org/report-problem/2.0/problem-report`      | Outbound only      |
