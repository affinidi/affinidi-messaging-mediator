### Fixed — a client with a post-quantum `did:peer` can sign in

- `/authenticate/challenge` refused a DID over 2,048 bytes, so a `did:peer:2`
  holding ML-DSA-65 and ML-KEM-1024 keys (about 5,100 bytes, as `pnm auth
  upgrade-pq` mints) could not connect. The limit is now 8,192 bytes, the
  Trust Tasks framework's own bound for a DID.
- A reverse proxy in front of the mediator must accept a request header of
  about 8 KB: the access token carries the DID.
