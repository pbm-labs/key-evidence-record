# Local witness

**TEST KEYS ONLY.** This is a local Level 1 witness, shaped for the Auctaine sign-in audit profile. It is not a service.

It starts a local example identity provider, reads the discovery document and then the `jwks_uri`, and signs one Observation per key on each read. The watch is declared at `PT1M`, the cadence that profile's reviewer described as the provider default. After the first reads the provider replaces its key, so the later records show the old key absent and the new key present. There is no rotation fact: authorization stays none.

The checkpoint is signed by a separate log key and anchored twice, with a test TSA token and a countersign set of 2 of 3. Those cosigners stand in for an archive kept apart from the witness.

```sh
python3 witness/observe.py
python3 verifier/verify.py examples/witness-local
```

To keep the watch running, and to resume the same chain later:

```sh
python3 witness/watch.py
python3 witness/watch.py --cycles 3 --every 2
python3 witness/watch.py --rotate
```

`--every` is the pause between reads. The signed declaration stays `PT1M`. `--rotate` replaces the provider key before the next reads. Ctrl-C writes a final checkpoint and stops. A later start continues the same records, checkpoints and anchors.

To watch a public issuer with the same adapter:

```sh
python3 witness/watch.py --issuer https://accounts.google.com --cycles 2 --every 2
python3 verifier/verify.py examples/witness-public
```

That run reads the discovery document, then the `jwks_uri` it names. The witness keys are still the local test keys. The bundle stays in `examples/witness-public/`, which is not committed.

The private keys are created on first run in `witness/private/`. That directory is not committed. The public halves are written into the bundle.

A pass means the signed bytes, the hash chain, the raw responses, the anchors, and the recomputed `asOf` answers check out. It does not mean a production witness saw a real provider's key.
