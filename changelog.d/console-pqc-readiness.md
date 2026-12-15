### Added — mediator-console PQC readiness screen

- New **PQC** screen (`9`; also in self-service mode). It reads DID documents
  only and sends nothing to the mediator. It shows:
  - which ML-KEM-1024 / ML-KEM-768 keys the mediator's DID publishes, whether
    it accepts `didcomm/v2;env=pq-hybrid`, and its ML-DSA signing keys;
  - what the mediator's release can open (ML-KEM-768 from 0.61, REST
    `/inbound` from 0.63, ML-KEM-1024 from 0.64), flagging a DID that
    advertises a key its release can't open;
  - your own DID's readiness, and whether your messages to the mediator are
    hybrid;
  - every DID in the address book, with a verdict, the share that has opted
    in, and whether a message routed to it through the mediator is hybrid on
    both layers.
- `mediator-admin`: new `pqc` module (`DidPqc`, `Readiness`,
  `hybrid_between`, `MediatorRelease`, `MediatorPqc`), and
  `MediatorConsole::pqc_of`, `mediator_pqc` and `pqc_survey`.
  `pqc_survey` resolves at most `PQC_SURVEY_MAX` (500) DIDs,
  `PQC_SURVEY_CONCURRENCY` (8) at a time. The screen counts the rest as not
  checked.
- The screen reports what DID documents advertise and what the mediator says
  its version is. It does not observe traffic. Resolution keeps the
  resolver's default public-hosts-only policy.
