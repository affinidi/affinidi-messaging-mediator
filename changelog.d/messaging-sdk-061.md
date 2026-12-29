### Changed — affinidi-messaging-sdk 0.61 and affinidi-tdk 0.63

- The admin client, the console, the setup wizard and the test mediator move to
  `affinidi-messaging-sdk` 0.61, `affinidi-tdk` 0.63 and
  `affinidi-messaging-didcomm-service` 0.49. **Behavioural change for
  consumers of these crates (R3.6):** a message that cannot be read because of
  a key rotation stays at the mediator for up to an hour, and is read once the
  key is there, instead of being deleted. A test that expects an unreadable
  message to be gone after one attempt has to change.
- The `vta` feature moves to `vta-sdk` 0.122.
- The mediator service's own handling of messages is unchanged.
- The console boxes its SDK requests. With SDK 0.61 their futures grew enough that a debug build
  overflowed the 2 MiB stack of a tokio worker thread; it now needs less stack than before the move.
