### Fixed — a client may publish a post-quantum key for DIDComm and one for TSP

- The mediator's DID resolver refused a `did:peer:2` holding both an
  ML-KEM-1024 key (DIDComm) and an `MLKEM768-X25519` key (TSP): it leaves only
  one key-encapsulation key uncounted against its 1,000-byte limit. The limit
  is now 4,096 counted bytes, so such a client (about 6,800 bytes in all) can
  sign in and be sent post-quantum messages over either protocol.
- A reverse proxy in front of the mediator must accept a request header of
  about 10 KB from such a client: the access token carries the DID.
