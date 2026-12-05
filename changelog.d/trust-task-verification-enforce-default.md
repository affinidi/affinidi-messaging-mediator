### Breaking — `security.trust_task_verification` defaults to `"enforce"`

- A management Trust Task (account, ACL, queue) that fails its acceptance
  checks is now refused with a problem report by default: a missing or
  invalid `proof`, a stale or missing `issuedAt`, an `issuer` that is not the
  authenticated sender, or a replayed (duplicate) id. Before, the default was
  `"warn"`, which logged and counted the failure and still ran the task.
  This applies to a config that does not set the key (or sets it empty) and
  to `TrustTaskVerification::default()`; `conf/mediator.toml` now sets
  `"enforce"`.
- `affinidi-messaging-sdk` 0.26.13 and later signs every Trust Task, so its
  clients are unaffected. Operators whose clients do not sign yet must set
  `trust_task_verification = "warn"` (env `TRUST_TASK_VERIFICATION=warn`)
  explicitly before upgrading. `"warn"` stays fully supported, and the
  mediator still logs a warning at startup while it is set.
- Before upgrading, check `trust_task_acceptance_failures_total` (label
  `mode="warn"`) on the running mediator: any growth there is a client whose
  tasks this release will refuse.
- `affinidi-messaging-test-mediator`: `TestMediator` now enforces by default,
  as in production; a test that needs the old behaviour calls
  `.trust_task_verification(TrustTaskVerification::Warn)`.
