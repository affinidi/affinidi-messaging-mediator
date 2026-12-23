### Added — Trust Task discovery states each type's acceptance window

- `trust-task-discovery` 0.4 and 0.5 responses now carry an
  `acceptanceWindow` (`maxAgeSeconds`, `clockSkewSeconds`) on each
  consequential type's entry: the window the mediator enforces (5 minutes,
  60 seconds of skew), never a wider one (VTI-TRN-047). Types held to no
  maximum age, and `ping`, carry none; there is no response-level window.
