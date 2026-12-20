### Changed — affinidi-messaging-sdk 0.59, affinidi-tsp 0.7.5, affinidi-tdk 0.61

- Moves to affinidi-messaging-sdk 0.59.0, affinidi-tsp 0.7.5, affinidi-tdk
  0.61.0 and (test mediator) affinidi-messaging-didcomm-service 0.47.0. The SDK
  now sends and receives hybrid post-quantum TSP: it seals to a recipient's
  `MLKEM768-X25519` key when the recipient publishes one, signs with ML-DSA-65
  when either posture is `hybrid` or `pq`, and refuses classical TSP when
  either side is `pq`. Clients on SDK 0.59 talking to a mediator that publishes
  a hybrid TSP key now seal to it; the mediator already opens those.
- vta-sdk 0.116 is still on SDK 0.58, so the `vta` build links two SDK copies
  until vta-sdk moves (allow-listed in `scripts/version-duplicates-allow.txt`).

### Changed — a routed TSP hop is re-sealed to the next hop's hybrid key

- **Behaviour (R3.6):** when the mediator holds a post-quantum TSP key or its
  DID is `pq`, a routed TSP layer it relays is re-sealed to the next hop's
  `MLKEM768-X25519` key when that hop publishes one, and signed with ML-DSA-65
  for a `hybrid` or `pq` hop (`affinidi_tsp::message::routed::pack_routed_with_keys`).
  Previously every re-sealed hop was Ed25519 + X25519.
- A `pq` mediator now relays a routed TSP message through a hop that publishes
  a hybrid key, where before it refused every routed hop
  (`e.p.message.tsp.reseal`, 422). It still refuses, with the same code, a hop
  that publishes only X25519.
- A mediator that holds no post-quantum TSP key and is not `pq` re-seals
  exactly as before.
