### Breaking — move to the affinidi TDK 0.53 generation and vta-sdk 0.102

- Every crate now builds on affinidi-tdk 0.53: affinidi-messaging-sdk 0.54,
  affinidi-messaging-didcomm 0.17, affinidi-messaging-didcomm-v1 0.4,
  affinidi-tsp 0.6, affinidi-secrets-resolver 0.7, affinidi-crypto 0.5,
  affinidi-did-common 0.6, affinidi-data-integrity 0.10,
  affinidi-did-resolver-cache-sdk 0.10, affinidi-tdk-common 0.9 and
  affinidi-messaging-mediator-types 0.2. Their types appear in this
  workspace's public APIs, so a consumer has to move to the same generation.
- The `vta` feature now uses vta-sdk 0.102, the first VTI release on the
  same generation.
- `test-mediator`'s dev-dependency on affinidi-messaging-didcomm-service moves
  to 0.42.
