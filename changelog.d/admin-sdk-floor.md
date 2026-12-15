### Fixed — `affinidi-messaging-mediator-admin` requires `affinidi-messaging-sdk` 0.55.3

- The admin crate decodes `monitor/event` 0.4 with `decode_monitor_event_v0_4`,
  added in `affinidi-messaging-sdk` 0.55.3, but required only 0.55.2, so a
  consumer whose lockfile held 0.55.2 (pnm's messaging console) failed to
  compile it. The workspace requirement is now 0.55.3.
