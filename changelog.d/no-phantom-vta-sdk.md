### Fixed — using the mediator as a library no longer locks an unused `vta-sdk`

- With the `tsp` feature on and `vta` off, a consumer's `Cargo.lock` still
  recorded `vta-sdk` and its `vti-specs*` crates, because the `tsp` feature
  named it as `vta-sdk?/tsp`. The feature is now set on the dependency itself.
  The mediator binary is unchanged.
