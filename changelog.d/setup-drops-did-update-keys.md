### Fixed — `mediator-setup` no longer stores a DID update key from a context export

- A context exported by an older VTA could include the pre-rotation key of the
  mediator's `did:webvh`, and setup wrote it to the secret backend with the
  operating keys and in the cached bundle. It is now written to neither. A
  mediator already set up that way replaces the cached bundle at its next
  successful refresh.
