### Fixed — The log line of a mux key that could not be checked again is one line

- When a mux member's key could not be looked up again, the debug log shows why.
  That text can quote what the DID's host answered; it is now a single line of
  bounded length. Nothing else changes.
