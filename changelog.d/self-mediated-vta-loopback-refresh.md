### Fixed — A self-mediated VTA is refreshed through the store, not by dialling ourselves

- When the VTA's DIDComm or TSP service routes through this mediator and the
  VTA is a local account here, the periodic VTA refresh no longer opens a
  client websocket back into this mediator, and no longer falls back to REST
  (which the VTA refuses for `vta/contexts/secrets`, a task that releases
  private keys). It signs the Trust Task request as the mediator's VTA
  credential, packs it end to end for the VTA (DIDComm authcrypt in the
  `binding/didcomm/0.1` envelope type, or a TSP message in the
  `binding/tsp/0.1` envelope sealed to the VTA's VID, with a relationship
  invite the first time),
  stores it in the VTA's queue (a live VTA connection is notified), and reads
  the reply from the credential DID's queue. Only the message that answers
  this request is taken and deleted, along with the VTA's accept (or cancel)
  of this relationship; every other message there is left alone.
  The reply must be signed by the VTA and answer this request, or the refresh
  fails as before and keeps the installed secrets (affinidi-messaging-mediator#438).
- When the VTA routes both transports here, the preferred one is tried first
  and the other in the same refresh if it gets no usable answer. A refusal
  from the VTA ends the attempt at once, with the VTA's reason, instead of
  waiting out the 30 s timeout.
- The TSP relationship is kept in the store (memory, Fjall, Redis), so a
  restart does not invite again; an exchange that gets no answer, or a cancel
  from the VTA, forgets it so the next refresh forms it again.
- The VTA credential must be a `did:key` and must hold an account here;
  otherwise the refresh takes its previous path.

### Added — `[secrets] vta_loopback_transport`

- `tsp` (default) or `didcomm`: which transport the loopback refresh uses when
  the VTA advertises both through this mediator. TSP is the default because it
  seals to the VTA's published key, the hybrid ML-KEM one when it has one;
  DIDComm from a `did:key` credential is classical. Env:
  `MEDIATOR_SECRETS_VTA_LOOPBACK_TRANSPORT`.
- The loopback never downgrades. When the VTA publishes a post-quantum key
  (an ML-KEM key with the DIDComm `pq-hybrid` profile, or a hybrid TSP key)
  and the DIDComm leg would be classical, that leg is not used: not as the
  fallback after a failed TSP exchange, and not when `didcomm` is named here,
  which then fails the refresh with "the VTA publishes a post-quantum key; the
  DIDComm loopback would be classical; use tsp". A classical VTA is reached
  over either transport as before.

### Added — `AuxiliaryStore::tsp_relationship_{get,put,remove}`

- A small typed record (`TspRelationshipRecord`: the invite's thread digest and
  when it was sent) keyed by both VIDs, implemented for the memory, Fjall and
  Redis stores. A third-party `MediatorStore` implementation must add the three
  methods.
