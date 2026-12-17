### Added — Trust Task proof sets: the mediator verifies them, and signs with one when its DID is hybrid or pq

A request whose `proof` is a set (Trust Tasks §4.7.4) is verified member by
member, all or nothing; with `post-quantum`, `mldsa65-jcs-2024` is an allowed
suite beside `eddsa`. A single Ed25519 proof from a classical client is
accepted as before, and the published-algorithm rule stays off.

A mediator whose DID's effective posture is `hybrid` or `pq`, and whose
secrets hold its `authentication` Ed25519 and ML-DSA-65 keys, signs its Trust
Task responses with an Ed25519 + ML-DSA-65 proof set (`proofPurpose`
`authentication`). A classical mediator keeps the single Ed25519 proof.
Requires trust-tasks-proof 0.49 (its `ml-dsa` feature is on under
`post-quantum`).
