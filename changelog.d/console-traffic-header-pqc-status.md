### Fixed — The console's traffic pane shows the post-quantum share, and the PQC tab its full status

- The live traffic pane's title carried the rate, the protocol mix, the
  post-quantum mix and the drop counts on one line, wider than the pane, so
  the post-quantum share was what got cut off. The mix now sits on the
  pane's bottom edge, protection first. Each count appears once, with its
  share beside it: `pq 1 (25%) · classical 3`, `tsp 4 (14%) · didcomm 25`.
- The PQC tab's status column fits its longest verdict
  (`classical (method can't opt in)` was cut at 24 characters), and the
  build line says published builds include `post-quantum` instead of only
  that the mediator does not report it.
