### Security — `mediator-common` requires `affinidi-net-guard` 0.1.3

- `affinidi-net-guard` 0.1.3 never lets an allowed range reach the
  cloud-metadata addresses outside link-local: `100.100.100.200`,
  `192.0.0.192` and `fd00:ec2::254`. The forwarding egress allow-list
  (`processors.forwarding.egress_allowed_cidrs`) already refuses a range that
  covers one of them. This adds the same rule one layer down, in the guard
  itself, including for a `ForwardingConfig` built in code. The requirement
  floor moves from 0.1.1 to 0.1.3.
