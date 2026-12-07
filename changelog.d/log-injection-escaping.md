### Security — attacker-supplied values are escaped in logs

- The forward next-hop resolution error and remote endpoint, and the message
  id and type in the non-conformant-layering warning, are logged as Debug
  fields (DEBUG next-hop lines show the next hop the same way). Control
  characters are escaped, so a crafted value cannot forge log lines
  (CWE-117).
