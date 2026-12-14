### Changed — did:key verification methods follow did-key spec #78

Moves to affinidi-did-common 0.6.5, affinidi-data-integrity 0.11.1 and
didwebvh-rs 0.10.2, which implement w3c-ccg/did-key-spec#78. An ML-DSA did:key
resolves with the `did:key:u…#vm` verification method, so a sender signing with
the spec form verifies. A base58btc (`z`) ML-DSA did:key is refused, as the spec
requires. The mediator's own did:keys are Ed25519, whose `did:key:z…#z…` form is
unchanged.
