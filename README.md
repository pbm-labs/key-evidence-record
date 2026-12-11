# Key Evidence Record

A signed record of which key an independent witness observed at a source, and when. It is built on SCITT (Supply Chain Integrity, Transparency, and Trust), with COSE signed statements (RFC 9943) and, at a second conformance level, COSE receipts (RFC 9942).

The record proves independent observation at a time. It does not prove that the key's holder authorized the key. Predecessor proof, registry observation and witness observation stay as separate facts, and a query returns one grade per axis (authorization, time), never a combined score.

## Status

Draft v0.1, for review. Fields can change after review. v0 stays available at tag `v0`.

## Contents

- [`spec.md`](spec.md): the draft specification.
- [`schema/ker-v0.1.schema.json`](schema/ker-v0.1.schema.json): JSON Schema for the payload.
- [`schema/profile-v0.1.schema.json`](schema/profile-v0.1.schema.json) and [`examples/profile-example.json`](examples/profile-example.json): adopter profile format and a neutral example.
- [`LICENSE`](LICENSE): Creative Commons Attribution 4.0 International.

## How to review

Comments are welcome as issues or as inline comments on `spec.md`. Two places where outside input would help most:

1. How to package an anchor proof so that a verifier can confirm a checkpoint offline (open point 3).
2. How the fact types map to the formats you already store or cite (open points 2 and 6).

## Editor

Pablo Buitrago, PBM Labs LLC.

## License

This specification is licensed under [CC BY 4.0](LICENSE).
