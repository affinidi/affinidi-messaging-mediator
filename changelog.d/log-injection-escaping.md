### Security — attacker-supplied values are escaped in logs

- The forward next-hop DID, its resolution error and the remote endpoint, and
  the sender, recipient, message id and type in the non-conformant-layering
  warning are now logged as Debug fields. Control characters are escaped, so
  a crafted `next` or `from` value cannot forge log lines (CWE-117).
