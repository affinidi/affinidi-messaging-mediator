### Changed — Quoted text in the log is one bounded line

- Text quoted from a message is cut to a fixed length and kept on one line: an
  error text to 2,048 bytes, a message id or type to 512 characters. Control
  characters are escaped.
- The address of a next hop, the method and path of a request and the `Origin`
  header are cut in the same way in log lines.
- A binary websocket frame that is not a message is logged by the reason.
- In a problem report, the comment and each argument repeat at most 9 KiB. A
  DID of up to 8,192 characters is still repeated whole. Problem codes are
  unchanged.
