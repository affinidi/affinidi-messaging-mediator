### Fixed — The log line of a refused proof is one line, without DIDs

- The reason a Trust Task's proof or a mux statement was refused can quote the
  proof, or what the signer's DID host answered. The log now shows it as a single
  line of bounded length, with DIDs as pseudonyms, also with
  `trust_task_verification = "warn"`. What the client is told is unchanged.
- The same goes for the debug line about a mux key that could not be checked
  again.
