### Fixed — A self-mediated VTA is refreshed through the store, not by dialling ourselves

- When the VTA's DIDComm or TSP service routes through this mediator and the
  VTA is a local account here, the periodic VTA refresh no longer opens a
  client websocket back into this mediator, and no longer falls back to REST
  (which the VTA refuses for `vta/contexts/secrets`, a task that releases
  private keys). It signs the Trust Task request as the mediator's VTA
  credential, packs it end to end for the VTA (DIDComm authcrypt, or a TSP
  message sealed to the VTA's VID, with a relationship invite the first time),
  stores it in the VTA's queue (a live VTA connection is notified), and reads
  the reply from the credential DID's queue. Only the message that answers
  this request is taken and deleted; every other message there is left alone.
  The reply must be signed by the VTA and answer this request, or the refresh
  fails as before and keeps the installed secrets (affinidi-messaging-mediator#438).
- The VTA credential must be a `did:key` and must hold an account here;
  otherwise the refresh takes its previous path.

### Added — `[secrets] vta_loopback_transport`

- `didcomm` (default) or `tsp`: which transport the loopback refresh uses when
  the VTA advertises both through this mediator. Env:
  `MEDIATOR_SECRETS_VTA_LOOPBACK_TRANSPORT`.
