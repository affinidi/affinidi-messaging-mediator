### Fixed — The log line of a wake gateway that does not resolve is short

- When the gateway of a wake handle does not resolve, the debug log names the
  gateway and the error, which can quote what the gateway's host answered. Each is
  now a single line of bounded length. What the client is told is unchanged.
