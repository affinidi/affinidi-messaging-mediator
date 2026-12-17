### Added — Post-quantum TSP: ML-DSA-65 signatures and the MLKEM768-X25519 hybrid KEM

- With `post-quantum` and `tsp` (both on by default), the mediator loads its
  own ML-DSA-65 key (under `authentication`) and `MLKEM768-X25519` key (under
  `keyAgreement`) when its DID publishes them and its operating secrets hold
  their private halves. It has no posture setting of its own: it follows its
  DID's effective `cryptoPosture` (`vta/dids/_shared/0.5` §21).
- Holding neither key, and not `pq`, every TSP path is unchanged: Ed25519 and
  X25519, as before.
- Otherwise, a message addressed to the mediator is opened with its active
  keys hybrid-first and verified with the sender's key of the scheme its
  signature names (ML-DSA-65 now verifies too). A message the mediator seals
  (Trust Task replies, mux events) goes to the key the recipient's document
  chooses, signed with ML-DSA-65 when the recipient is `hybrid` or `pq`. A
  reply to a message opened with the hybrid key is sealed under the hybrid
  too, never downgraded.
- The console's post-quantum screen shows the mediator's TSP posture and its
  `MLKEM768-X25519` and ML-DSA-65 keys.
- Requires affinidi-tsp 0.7.3, affinidi-crypto 0.5.5, affinidi-secrets-resolver
  0.7.5 and affinidi-did-common 0.6.6.

### Breaking — A `pq` mediator refuses classical and unencrypted TSP

- When the mediator's DID's effective posture is `pq`, a TSP message addressed
  to it that is Ed25519-signed, sealed to X25519, sealed-box or signed-only is
  refused (`message.tsp.unpack`), it will not seal to a recipient without an
  `MLKEM768-X25519` key, and it refuses to re-seal a routed hop (routed layers
  are classical only). Opaque pass-through to local accounts is unaffected. No
  posture is `pq` unless its DID declares it with the full suite; a VTA
  refuses to set `pq` today.

### Fixed — the console reports a post-quantum key that does not decode

`DidPqc` lists the DID's keys whose public key does not decode
(`undecodable_keys`), and `MediatorPqc::issues` reports each one first as
`MediatorIssue::UndecodableKey`. A corrupted or tampered key used to read as
"no key", so the DID looked classical rather than broken.
