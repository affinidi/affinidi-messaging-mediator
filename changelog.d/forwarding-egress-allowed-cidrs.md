### Added — `processors.forwarding.egress_allowed_cidrs` for internal mediator meshes

- A mediator could forward only to globally routable next hops, so peer
  mediators on an internal network were unreachable. The new
  `processors.forwarding.egress_allowed_cidrs` key (env
  `PROCESSOR_FORWARDING_EGRESS_ALLOWED_CIDRS`) takes comma-separated CIDR
  ranges, such as `"10.20.0.0/16, fd00:1234::/32"`, that the forwarding egress
  guard admits. It applies both when a forward or TSP relay arrives and when
  the processor sends it, including to what a name resolves to.
- Empty, the default, keeps the guard fail-closed. A range never admits
  loopback or link-local (cloud metadata) addresses, even when it covers them.
  Peers are still reached over `https`/`wss`, and special-use names
  (`*.internal`, `*.local`, single labels) are still refused. A value that is
  not a CIDR stops startup. The processor logs the admitted ranges when it
  starts.
- `mediator-common`: `ForwardingConfig::egress_allowed_cidrs` (serde default
  empty, so the standalone processor's TOML reads `egress_allowed_cidrs = []`),
  `ForwardingConfig::egress_policy`, `parse_egress_allowed_cidrs`, and the
  re-exported `Cidr` and `EgressPolicy`. `forwarding_egress_policy` now takes
  the allowed ranges, and `vet_forward_endpoint` takes the policy.
- `test-mediator`: `TestMediatorBuilder::egress_allowed_cidrs`, and `Cidr`
  re-exported.
