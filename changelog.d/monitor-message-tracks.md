### Added — The console's monitor follows messages, not steps, and can fill the screen

- The traffic monitor shows one row per message. A coloured track fills in as
  it is received, stored, delivered and collected, with the time it took; a
  message still waiting turns yellow, then red, and a refused one says why. A
  legend is always shown, and `?` explains the tracks in full.
- Traffic with the mediator itself (pickup requests, Trust Tasks) is counted on
  a line of its own, and no longer in the message count or the TSP and
  post-quantum shares. `C` lists it.
- `M` gives the monitor the whole screen: protocol, protection, size and
  channels for each message, and the selected one step by step. `⏎` keeps to
  the messages between its two accounts.
- `v` changes the view. New is `flow`, who is sending to whom; the old
  line-per-step feed is `steps`.
