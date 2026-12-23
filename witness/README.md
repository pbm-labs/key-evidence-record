# Local witness

**TEST KEYS ONLY.** This is a local Level 1 witness, not a service.

It fetches one public key directory, signs a watch declaration and one Observation per key, chains the records, and signs a checkpoint. It then writes a bundle under [`examples/witness-local/`](../examples/witness-local/). The reference verifier checks that bundle.

```sh
python3 witness/observe.py
python3 verifier/verify.py examples/witness-local
```

The default source is `https://www.googleapis.com/oauth2/v3/certs`. Another https JWKS:

```sh
python3 witness/observe.py --source https://www.googleapis.com/oauth2/v3/certs
```

The private keys are created on first run in `witness/private/keys.json`. That directory is not committed. The public half is written into the bundle as `witness-keys.json`.

The checkpoint has no anchor. A time-stamp token or a countersign set is what would let a later reader trust the witness clock. Until then the verifier reports the missing anchor as not checked.

A pass means the signed bytes, the hash chain, the raw response, and the recomputed `asOf` answer check out. It does not mean a production witness saw the key.
