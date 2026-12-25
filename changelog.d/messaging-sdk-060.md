### Changed — on affinidi-messaging-sdk 0.60 and affinidi-tdk 0.62

- The workspace moves to `affinidi-messaging-sdk` 0.60 and `affinidi-tdk` 0.62
  (and `affinidi-messaging-didcomm` 0.17.4; the test mediator to
  `affinidi-messaging-didcomm-service` 0.48), the generation the VTI services
  move to for VTI-KEY-152 (signed-anoncrypt senders) and delivery receipts under
  a receipt policy (`affinidi-messaging-delivery` 0.4, VTI-TRN-061). The
  mediator's own forwarding, storage and authentication are unchanged.
- `vta-sdk` 0.116 is still on the SDK 0.58 / affinidi-tdk 0.60 generation, so
  the `vta` feature brings a second SDK, affinidi-tdk and delivery copy until
  `vta-sdk` releases on SDK 0.60; the three are allow-listed with a review-by
  date.
