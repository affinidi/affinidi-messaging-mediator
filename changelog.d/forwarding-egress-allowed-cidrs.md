### Added — `processors.forwarding.egress_allowed_cidrs` for internal mediator meshes

- A mediator could forward only to globally routable next hops, so peer
  mediators on an internal network were unreachable. The new
  `processors.forwarding.egress_allowed_cidrs` key (env
  `PROCESSOR_FORWARDING_EGRESS_ALLOWED_CIDRS`) takes comma-separated CIDR
  ranges, such as `"10.20.0.0/16, fd00:1234::/32"`, that the forwarding egress
  guard admits. It applies both when a forward or TSP relay arrives and when
  the processor sends it, including to what a name resolves to.
- Empty, the default, keeps the guard fail-closed. Each range must sit inside
  a private block (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `100.64.0.0/10` or `fc00::/7`) and must not cover a cloud-metadata address
  in one: Alibaba Cloud's `100.100.100.200` or AWS's IPv6 IMDS
  `fd00:ec2::254`. So `fd00::/8`, `100.64.0.0/10`, `0.0.0.0/0` and public
  ranges are refused; list narrower ones. Loopback and link-local addresses
  (`169.254.169.254`) are never admitted.
  Peers are still reached over `https`/`wss`, and special-use names
  (`*.internal`, `*.local`, single labels) are still refused. A value that is
  not a CIDR stops startup. The processor logs the admitted ranges when it
  starts.
- `mediator-common`: `ForwardingConfig::egress_allowed_cidrs` (serde default
  empty, so the standalone processor's TOML reads `egress_allowed_cidrs = []`),
  `ForwardingConfig::egress_policy`, `parse_egress_allowed_cidrs`,
  `check_mesh_range` (a range that fails it is left out of the policy even
  when set in code), and the
  re-exported `Cidr` and `EgressPolicy`. `forwarding_egress_policy` now takes
  the allowed ranges, and `vet_forward_endpoint` takes the policy.
- `test-mediator`: `TestMediatorBuilder::egress_allowed_cidrs`, and `Cidr`
  re-exported.
