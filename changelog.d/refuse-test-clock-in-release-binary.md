### Security — A release `mediator` binary refuses to build with `test-clock`

- The test-only `test-clock` feature admits loopback and plaintext forwarding
  next hops. A release build of the `mediator` binary with it enabled (for
  example a `cargo build --release --workspace`, which unifies the test
  fixture's features) now fails to compile. The library and debug builds are
  unchanged.
- `mediator-common` exposes `TEST_CLOCK`, true when the feature is compiled in.
