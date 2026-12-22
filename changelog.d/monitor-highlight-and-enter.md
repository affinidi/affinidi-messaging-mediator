### Fixed — The monitor's selected queue row keeps its quota bars, and Enter inspects a message

- Selecting a row in the queue ranking (Queues, and the Dashboard's busiest
  queues) reversed the whole row, quota bars included, so the bar's fill and
  track turned into one solid block. Only the row's text is highlighted now.
- On an account's queue, `⏎` inspects the selected message, as it opens the
  selected row on every other table; `i` still does.
