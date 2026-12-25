# Check a citation

A decision, a verdict, or an audit note can name a Key Evidence Record by its hash and a location. That pair is a citation. The location does not have to be trusted. The hash does the checking: fetch the bytes, hash them, and compare.

This note is for someone who wants to see that check, not for someone implementing the whole specification. The specification is [`spec.md`](../spec.md). The bytes are in the example bundles.

## What you need

- Python 3, with `cbor2`, `jsonschema`, and `cryptography`
- OpenSSL, for the time-stamp tokens
- This repository

```sh
pip install cbor2 jsonschema cryptography
```

The keys in the examples are test keys. A pass means those bytes check out. It does not mean a real witness saw a real key.

## Run the verifier

From the repository root:

```sh
python3 verifier/verify.py
```

That checks the example bundles:

- [`examples/test-vectors/`](../examples/test-vectors/): the specification suite
- [`examples/auctaine-vectors/`](../examples/auctaine-vectors/): the sign-in audit profile
- [`examples/evm-vectors/`](../examples/evm-vectors/): the `evm-receipt-proof` anchor

One bundle:

```sh
python3 verifier/verify.py examples/auctaine-vectors
```

A clean run prints `ok` and a count. A failed check prints `fail` and the reason. A check the verifier cannot make prints `not checked`, and is not treated as valid.

## What the verifier checks

- Each file listed in `bundle.json` still has the hash the manifest names
- Each record is a canonical `COSE_Sign1`, signed by a key in the witness key set
- Each record's `prev` is the hash of the record before it
- An observation's `documentHash` matches a raw response, and a present key's fingerprint is the thumbprint of a key in that response
- A watch declaration hash on an observation matches a signed watch in the bundle
- A checkpoint covers the chain up to its size, and its anchors check against the test roots in `trust/`
- A decision citation names a record whose hash is the one cited
- The cases under `negative/` are rejected
- A stored `asOf` answer matches the answer recomputed from the records that existed at that time

## Make a new bundle

```sh
python3 witness/observe.py
python3 verifier/verify.py examples/witness-local
```

The local witness watches an example identity provider and signs what it saw with test keys. The private keys stay in `witness/private/`, which is not committed. The checkpoint carries a TSA token and a countersign set. The TSA token comes from DigiCert when that public service answers, and from the local test authority otherwise. A second token from FreeTSA is added when that service answers. A local Anvil chain can add an `evm-receipt-proof`. `python3 witness/watch.py` keeps reading on the declared cadence and, on a later start, continues the same chain. `python3 witness/watch.py --issuer https://accounts.google.com` does the same against a public issuer, and writes `examples/witness-public/`. `python3 witness/watch.py --adapter did-web` reads a did:web document. `python3 witness/watch.py --adapter http-message-signatures-directory` reads a key directory. `python3 witness/serve.py --all` keeps those watches running and serves each citation at `http://127.0.0.1:8770/records/NNN`. Fetch those bytes, hash them, and compare with the citation. The same store answers `asOf` for a time and a decision class. After each checkpoint the watch writes Level 2 inclusion receipts. `python3 witness/publish.py` copies a snapshot to [ker.pbm-labs.com](https://ker.pbm-labs.com), where a citation such as `https://ker.pbm-labs.com/records/001` returns the signed bytes, and `https://ker.pbm-labs.com/level2/001` returns the Level 2 receipt. The same snapshot publishes each watch bundle, for example `https://ker.pbm-labs.com/bundle.zip`, so the offline verifier can check the records, the raw responses and the anchors. Production citations wait for v1.

## See the two decisions

```sh
python3 demo/serve.py
```

Open http://127.0.0.1:8765. The page shows the high-consequence decision at 15:00 and the routine decision at 15:04. Both cite the observation fetched at 14:59:20. At 15:00 that observation is 40 seconds old and inside the one-minute window. At 15:04 it is 4 minutes 40 seconds old: inside the routine limit of 10 minutes, and the one-minute rule does not apply. If `python3 witness/observe.py` or `python3 witness/watch.py` has been run, the same page also shows the local watch, including each key that was replaced. If the public watch has been run, the page also shows the keys that issuer was publishing.

**Change one byte and check again** copies the bundle, flips one byte of the cited record, and runs the verifier on the copy. The check fails. The original bundle is left as it is.

## What a pass does not say

The witness signed what it says it saw. Whether the source served that content to the witness is not something the receipt proves. Independent witnesses, and a raw response whose hash matches, are how that trust is reduced. An anchor checks only against a root the verifier already chose to trust. In the specification vectors that root is the test authority in `trust/`. A running watch also trusts DigiCert's timestamp root and FreeTSA's root, stored beside the local test root. An `evm-receipt-proof` from the local Anvil chain checks against the block hashes in `trust/`.
