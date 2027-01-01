### Changed — affinidi-messaging-sdk 0.63 and affinidi-tdk 0.65

- The workspace moves to `affinidi-messaging-sdk` 0.63, `affinidi-tdk` 0.65 and
  (test mediator) `affinidi-messaging-didcomm-service` 0.51. The admin and
  test-mediator crates have SDK types in their public API, so move your own
  requirement on the SDK in the same change. No signature changes.
- **Behavioural change for consumers of these crates (R3.6):** a queued message
  whose sender's DID document is not held yet stays at the mediator, and is read
  once the document is there.
- The mediator service's own handling of messages is unchanged.
- `vta-sdk` is still on SDK 0.60, so the `vta` build links two SDK copies as
  before.
