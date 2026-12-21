### Fixed — Post-quantum clients with an ML-KEM did:peer:2 resolve on default settings

- A client whose `did:peer:2` carries an ML-KEM-512/768/1024 or X-Wing
  key-agreement (`E`) key now resolves through the mediator's resolver on
  default `[did_resolver]` settings, so the mediator sees its
  `didcomm/v2;env=pq-hybrid` opt-in and packs hybrid post-quantum authcrypt
  to it. Before, such a DID did not resolve on defaults. Requires affinidi-did-common 0.6.7,
  affinidi-encoding 0.2.5 and affinidi-did-resolver-cache-sdk 0.11.4 (the
  size guard leaves one ML-KEM/X-Wing `E` key per `did:peer:2` uncounted; the
  cache's byte budget floor is now 384 KiB, which the mediator does not
  override).
- Resolved `did:peer:2` services now keep their short-form `a` (accept) and
  `r` (routing keys) entries, and services are bounded to 32
  endpoints/entries and 16,384-byte entries. The mediator reads only service
  endpoint URIs when it forwards or checks a DID's services, never their
  routing keys, so forwarding is unchanged.
