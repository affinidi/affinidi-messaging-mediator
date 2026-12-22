### Changed — a sign-in challenge expires after 3 minutes, not 15

- `/authenticate/challenge` is unauthenticated and stores the DID it is asked
  for until the challenge is answered. Since that DID may now be 8 KB (it was
  2 KB), an unanswered challenge is kept for 180 seconds instead of 900, so
  abandoned ones hold no more storage than before.
- The Fjall and in-memory stores clear expired sessions every minute instead
  of every 5 minutes. Redis expires them itself.
