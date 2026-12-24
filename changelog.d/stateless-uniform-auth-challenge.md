### Breaking — `/authenticate/challenge` answers every DID alike; refusal moves to the answer

- The challenge endpoint no longer refuses an unknown DID under
  `explicit_allow`, or a blocked DID, with `403 authentication.blocked`: it
  answered those with a refusal and everyone else with a challenge, which let
  an unauthenticated caller tell which DIDs hold accounts (VTI-SES-007). Every
  DID-shaped request now gets a challenge of the same form, and the same
  `403 authentication.blocked` comes from `/authenticate` or
  `/tsp/authenticate`, once the DID has answered with a signature that
  verifies. A client that treated a 403 from the challenge as final now sees
  it one step later.
- Challenges are stateless (VTI-SES-005, VTI-SES-007): nothing is read or
  written for an unanswered one. The `session_id` (now 48 hex digits) carries
  a 128-bit nonce and the expiry, and the challenge (now 64 hex digits) is an
  HMAC over the DID's account hash and the `session_id`, keyed from the JWT
  secret, so every instance sharing that secret can redeem it. A challenge is
  recorded when its answer verifies and kept until it expires (180 s), so it
  is redeemed at most once. Clients that treat both values as opaque strings,
  as the SDK does, are unaffected.
- The per-IP rate limit on the endpoint is unchanged.
