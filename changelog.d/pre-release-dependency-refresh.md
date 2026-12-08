### Changed — dependency refresh before release

- Moved to the latest compatible version of every dependency (both
  `Cargo.lock` and `fuzz/Cargo.lock`). This includes affinidi-tdk 0.53.1,
  trust-tasks-rs 0.44.9, hyper 1.13, rustls 0.23.48, redis 1.8.4 and the AWS
  SDKs, and replaces the yanked pin-project-lite 0.2.17.
- New major versions: vta-sdk 0.106, axum-server 0.9, metrics 0.25 with
  metrics-exporter-prometheus 0.19 (and metrics-util 0.21 in tests),
  tikv-jemallocator 0.8 (still `_rjem_`-prefixed, so `_rjem_malloc_conf`
  tuning is unchanged) and google-cloud-secretmanager-v1 2.0 with
  google-cloud-gax 1.15.
- `deny.toml`: removed seven licence entries no crate uses any more, and
  allowed Apache-2.0 WITH LLVM-exception for the build-only
  `ar_archive_writer`.
- The developer-only Credo interop harness (`interop/didcomm-v1`) overrides
  `tar` to 8.x, clearing its node-tar advisories.
