### Changed — didwebvh-rs 0.11 and vta-sdk 0.111

Moves to didwebvh-rs 0.11 (with affinidi-did-resolver-cache-sdk 0.11.3) and
vta-sdk 0.111, which is built on it. did:webvh resolution now refuses a log
whose `parameters.method` is unknown (it was read as `did:webvh:1.0`) and
verifies every proof of a proof set. The lockfile takes vta-signing 0.3.1,
which vta-sdk 0.111 needs.
