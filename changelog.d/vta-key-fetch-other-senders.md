### Fixed — the VTA key refresh keeps to its time limit

- The key refresh through the mediator's own queue skips messages that name
  another sender than the VTA without opening them, and reading a message counts
  against its time limit.
