### Changed — trust-tasks 0.45

- Moved to trust-tasks-rs 0.45, trust-tasks-proof 0.46 and
  trust-tasks-build 0.3.2, with affinidi-messaging-sdk 0.54.4 and vta-sdk
  0.107 (both accept trust-tasks-rs 0.44 or 0.45). The only API removed in
  trust-tasks-rs 0.45 is `DiscoveryRegistry::require_ext`, which the mediator
  does not use; there is no wire or behaviour change.
