### Changed — The console reads no keys from an oversized DID document

- `MediatorConsole::pqc_of` reports a DID document that lists more keys than
  `affinidi-did-common` 0.6.12 allows as an error, and `DidPqc::assess` reads
  no key from it.
