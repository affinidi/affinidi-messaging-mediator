### Fixed — A signer whose DID can't be looked up now is told to try again

- A Trust Task whose proof could not be checked, because the signer's DID
  document could not be fetched at that moment, was refused with `proofInvalid`,
  which a client takes as final. The answer is now `unavailable` (503), which may
  be retried. Mux statements are answered `didUnresolvable` in the same case
  instead of `statementProofInvalid`. The proof is accepted in neither case.
- The same goes for a `did:webvh` whose witness proofs could not be downloaded.
  For a `did:scid`, these and a log older than the one held are still answered
  `proofInvalid`. So is a proof by a new key while the mediator still holds the
  signer's older document and the DID's host does not answer.
- With a resolver service (`did_resolver.address`), every error of that service
  is answered `unavailable`, also for a DID that does not exist or is
  deactivated: the mediator can't tell them apart.
- `trust_task_acceptance_failures_total` counts these refusals with the reason
  `signer_unresolved` instead of `proof_invalid`.
- The log line of a refused proof or mux statement is a single line and shows DIDs
  as pseudonyms, also with `trust_task_verification = "warn"`.
