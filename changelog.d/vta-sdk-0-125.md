### Changed — vta-sdk 0.125

- The mediator takes `vta-sdk` 0.125, which is on `affinidi-messaging-sdk` 0.63
  and `affinidi-tdk` 0.65 like the rest of the workspace. The `vta` build links
  one copy of each.
- The mediator asks its VTA for its keys as before
  (`vta/contexts/secrets/1.0`).
- When `mediator_did` is set and the VTA context has another DID, the keys are
  refused before they replace the cached ones. At the start the mediator stops
  with an error that names both DIDs. A running mediator logs a warning and
  keeps its keys.
- **If `mediator_did` is not set,** the DID of the VTA context is compared with
  that of the cached keys. After you give the context another DID on purpose,
  the mediator does not start while the cache still holds keys of the old DID
  that have not expired. Set `mediator_did` to the new DID. Before, it started
  with a warning.
- **Going back to an older release:** the cached keys keep their form, so an
  older mediator reads what this one stored. Nothing has to be done.
