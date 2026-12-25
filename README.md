# Key Evidence Record

A signed record of which key an independent witness observed at a source, and when. It is built on SCITT (Supply Chain Integrity, Transparency, and Trust), with COSE signed statements (RFC 9943) and, at a second conformance level, COSE receipts (RFC 9942).

The record proves independent observation at a time. It does not prove that the key's holder authorized the key. Predecessor proof, registry observation and witness observation stay as separate facts, and a query returns one grade per axis (authorization, time), never a combined score.

## Status

Draft v0.2, for review. Fields can change after review. v0 and v0.1 stay available at tags `v0` and `v0.1`.

## Contents

- [`spec.md`](spec.md): the draft specification.
- [`schema/ker-v0.2.schema.json`](schema/ker-v0.2.schema.json): JSON Schema for the payload, the `asOf` answer and the evaluation block.
- [`schema/profile-v0.2.schema.json`](schema/profile-v0.2.schema.json) and [`examples/profile-example.json`](examples/profile-example.json): adopter profile format and a neutral example. The vectors and the `asOf` example use that file. [`examples/auctaine-sign-in-audit.json`](examples/auctaine-sign-in-audit.json), [`examples/agentbadge-scan-verdict.json`](examples/agentbadge-scan-verdict.json) and [`examples/identigate-action-approval.json`](examples/identigate-action-approval.json) are separate drafts for review. The Auctaine draft uses the defaults its reviewer stated. The IdentiGate draft follows the staging approval request.
- [`examples/test-vectors/`](examples/test-vectors/): signed records, a hash chain, two anchored checkpoints, raw responses, an expected `asOf` answer, a decision record citing a record, a bundle manifest, a Level 2 receipt, and cases that must fail. [`check-class-names.py`](examples/test-vectors/check-class-names.py) is the reference check for the one profile rule the schema cannot express. Every check runs offline on those bytes, with OpenSSL or a CBOR reader; see its [README](examples/test-vectors/README.md). Test keys only. [`examples/auctaine-vectors/`](examples/auctaine-vectors/) is a separate set for the Auctaine draft. [`examples/evm-vectors/`](examples/evm-vectors/) is the `evm-receipt-proof` vector.
- [`verifier/verify.py`](verifier/verify.py): one offline check for either bundle. It recomputes the `asOf` answer from the records and compares it with the stored answer. [`docs/check-a-citation.md`](docs/check-a-citation.md) says how to run it and what a pass does not say.
- [`witness/observe.py`](witness/observe.py): a local Level 1 witness for the Auctaine sign-in audit profile. It watches an example identity provider, records a key replacement, anchors the checkpoint, and writes a bundle the verifier accepts. [`witness/watch.py`](witness/watch.py) keeps that watch running and resumes the same chain later. `python3 witness/watch.py --issuer https://accounts.google.com` watches a public issuer with the same adapter. `python3 witness/watch.py --adapter did-web` watches a public did:web document. `python3 witness/watch.py --adapter http-message-signatures-directory` watches a public key directory. [`witness/serve.py`](witness/serve.py) keeps the watch running and serves each citation at `http://127.0.0.1:8770/records/NNN`, with an `asOf` query. `python3 witness/serve.py --all` runs the public issuer, the did:web watch, the directory watch, and the local provider together. Checkpoints are stamped by DigiCert and FreeTSA when those services answer, and by a local Anvil chain. After each checkpoint the watch writes Level 2 inclusion receipts. [`witness/publish.py`](witness/publish.py) copies a snapshot to the public citation host, including each watch bundle and a zip of that bundle. The private keys stay uncommitted.
- [`demo/`](demo/): a local page for the two Auctaine decisions, and for a watch when it has been run. `python3 demo/serve.py`, then open http://127.0.0.1:8765.
- [`site/`](site/): a static page for the draft, with a published citation check. The public host is [ker.pbm-labs.com](https://ker.pbm-labs.com). With Node 22.19 or newer, `npm install` and `npm run deploy` publish `site/` there.
- [`LICENSE`](LICENSE): Creative Commons Attribution 4.0 International.

## How to review

Comments are welcome as issues or as inline comments on `spec.md`. Two places where outside input would help most:

1. How the fact types map to the formats you already store or cite (open points 2 and 6).
2. Whether a Level 2 log should be run by the witness or submitted to a third-party SCITT transparency service (open point 1).

The quickest way to judge either is the test vectors: take a citation from `decision-record.json` and check the record it names offline against `bundle.json`, without calling any service. `python3 verifier/verify.py` runs that check.

## Editor

Pablo Buitrago, PBM Labs LLC.

## License

This specification is licensed under [CC BY 4.0](LICENSE).
