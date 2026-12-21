### Fixed — The VTA key refresh loads the TSP hybrid key, as boot does

- The periodic VTA refresh decoded every key in the bundle by its multibase
  prefix. The TSP MLKEM768-X25519 key is a bare seed with no multicodec
  (`keys/_shared/0.5` §10.4), so once the mediator's DID was raised to
  `hybrid` every refresh failed ("could not decode VTA operating secret …
  expected 'z' (base58btc) or 'u' (base64url), got 'u'"). The mediator kept
  the keys it booted with, and TSP sealed to the new key failed with an HPKE
  tag mismatch. Boot and refresh now convert a VTA entry the same way, so the
  refresh loads that key from its seed by its key type; a build without
  `post-quantum` skips it, as boot does, rather than failing the refresh.
