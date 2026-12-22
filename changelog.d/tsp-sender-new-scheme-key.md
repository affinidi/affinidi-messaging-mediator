### Fixed — A TSP sender that has just gone hybrid is re-resolved

- A sender whose new DID document adds a key of a new signature scheme (a VTA
  moving its own DID to `hybrid` signs TSP with ML-DSA-65 from then on) was
  refused with `e.p.message.tsp.resolve` ("publishes no MlDsa65 key under
  authentication") until the mediator's cached copy of its document expired,
  so every reply the VTA routed through the mediator failed with a 502. A
  missing key for the message's scheme is now a reason to re-resolve the
  sender once, under the same gate as a signature that does not verify.
