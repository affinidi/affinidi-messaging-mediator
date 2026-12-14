### Fixed — a hybrid post-quantum envelope POSTed to `/inbound` is no longer refused

- The REST inbound handler parses the envelope and stores its re-serialised
  form. That form dropped the per-recipient `pq_kid` and `ek` of a hybrid
  envelope (`ECDH-ES+MLKEM768+A256KW`, `ECDH-1PU+MLKEM768+A256KW`), so the
  mediator could not open it and answered 403. The same envelope over
  WebSocket worked. Both fields are now kept. `/authenticate` and
  `/authenticate/refresh` parse the same struct and are fixed too.
- A classical envelope is stored byte for byte as before, so its message id
  does not change.
