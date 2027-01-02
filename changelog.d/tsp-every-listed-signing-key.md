### Fixed — TSP sign-in and messages accept every signing key the sender lists

- While a client replaces its signing key, its DID document lists the old key
  and the new one. The mediator checked signatures against the first listed key
  only, so it refused a TSP sign-in and TSP messages signed with the new key
  until the old one was gone. It now accepts each signing key that the client's
  current document lists under `authentication`. A key the document no longer
  lists is refused, as before.
- The rule that suspends mux grants after a sign-in with an unknown key looks at
  the key that signed.
- Requires `affinidi-tsp` 0.7.9.
