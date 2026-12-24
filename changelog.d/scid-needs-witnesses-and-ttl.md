### Breaking — `mediator-setup` presents a mediator as did:scid only with witnesses and a bounded ttl

- `--present-as-scid` (recipe `identity.present_as = "scid"`, and the
  wizard's did:scid choice) is now refused unless the did:webvh log names its
  witnesses and threshold from version 1 and states a `ttl` of at most 86400
  seconds (VTI-KEY-165). New flags `--webvh-witness` (repeatable),
  `--webvh-witness-threshold` and `--webvh-ttl`, and recipe keys
  `identity.witnesses`, `identity.witness_threshold` and `identity.ttl`, set
  them; they also apply to a plain did:webvh log.
- The generator never holds a witness key, so the log is written without the
  witnesses' approvals: collect them and publish
  `/.well-known/did-witness.json` beside `did.jsonl` before peers resolve the
  DID. The mediator does not serve that file.
- A recipe that set `present_as = "scid"` without these keys now fails.
