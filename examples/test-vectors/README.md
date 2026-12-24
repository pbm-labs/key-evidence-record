# Key Evidence Record v0.2 test vectors

**TEST KEYS ONLY.** Every key, certificate and time-stamp authority here was generated for these vectors. Never trust them for anything real.

These files exercise the v0.2 spec end to end: signed records, a hash chain, two checkpoints with their anchors, raw responses, a Level 2 record, an expected `asOf` answer with its evaluation, a decision record that cites a record, and cases that must fail. Nothing here is a service or an API; every check below runs offline on these bytes.

## Scenario

One witness (`https://witness.example.org`) watches one subject (`https://agent.example.com`) at two sources:

- **keys.json** (`/.well-known/keys.json`): watch declared at `PT6H`, no explicit tolerance, so the default is a tenth (`PT36M`). Key A is published first, then A and B together, then B alone. Along the way: two consecutive checks skipped, two consecutive `unavailable` checks, an `absent` A between two `present` A and another `absent` A at the same instant as the last `present` A (two observation conflicts, one at the endpoint), one more skipped check, and A finally `absent`. One fetch time is written with a `+02:00` offset and a fraction of a second. The last check before the decision is `unavailable` exactly at `asOf`, which would make a gap of zero length, so no gap is listed for it. That record has `fetchedAt` equal to `recordedAt`, which the case forces: a zero-length gap needs the unavailable `fetchedAt` at `asOf`, and a record exists at `asOf` only when its `recordedAt` is at or before it. Its `reasonDetail` is the same text as the other two timeouts and should not be read as ten seconds having elapsed; records 04 and 05 are the ones that show the ten seconds between `fetchedAt` and `recordedAt`.
- **directory** (`/.well-known/http-message-signatures-directory`): watch declared as `PT60M` with an explicit `tolerance` of `PT300S` (both written in non-canonical form on purpose), ended at `2026-12-04T01:30:00Z`. One check skipped.

Also recorded: a Rotation from A to B (mode predecessor-signature, with the signed transition in `raw/`), a conflicting Rotation from A to C (mode registry-endorsement), and two Loss declarations for A recorded after the decision: one observed, and one supplied that `corrects` it.

The decision is at `asOf` = `2026-12-04T03:00:00Z`, under the `high-consequence` class of [`../profile-example.json`](../profile-example.json) (`maxObservationAge` `PT5M`, decision window `PT1M`). An Observation of B fetched at 02:59:20.750 meets the window, and its age is rounded down to `PT39S`. Another, fetched at 02:59:50 but recorded at 03:00:05, is after `asOf` by `recordedAt` and is not used.

There are 27 records and two checkpoints. Checkpoint 1 covers records 01 to 22 and was cosigned by 2 of 3 cosigners at 01:05, before the decision. Checkpoint 2 covers all 27, was cosigned on 12-11, and carries a time-stamp token from a test TSA whose time is the moment these files were generated. Each pair's `anchors` come from the checkpoint that covers the latest record the pair cites in any of its lists.

## Files

| Path | What it is |
| --- | --- |
| `witness-keys.json` | Witness key set: `w-rec-1` signs records and watch declarations, `w-log-1` signs the checkpoint |
| `agent-keys.json` | The agent keys A, B and C with their JWK thumbprints |
| `records/NN-*.cose` | The 27 records, in chain order. `NN-*.payload.json` is a readable copy of each payload |
| `watch/*.cose` | The two signed watch declarations |
| `raw/` | Raw responses (JWKS and directory files), the signed rotation, the registry listing, the loss notice and the TLS leaf |
| `checkpoint-N.cose`, `anchored-checkpoint-N.json` | The two checkpoints, and each checkpoint with its anchors |
| `anchors/` | The countersign sets of both checkpoints and the time-stamp token of checkpoint 2 |
| `trust/` | The roots a verifier must already trust: the test TSA root and certificate, and the cosigner key sets |
| `level2/01-with-receipt.cose` | Record 01 with an RFC 9942 inclusion receipt under label 394 |
| `level2/checkpoint.cose` | Level 2 checkpoint whose head is the Merkle root of the 27 records |
| `asof-answer.json` | The expected `asOf` answer, with the `evaluation` block |
| `decision-record.json` | A relying party's decision record citing the record it relied on |
| `bundle.json` | The bundle manifest: each file with its role and SHA-256 |
| `negative/` | Cases that must fail |

Record locations `https://evidence.example.com/records/NN` map to `records/NN-*.cose`.

## Verify with OpenSSL

A record's `recordHash` is the SHA-256 of the file, in base64url without padding (Level 1 records carry no receipts). This pipeline works on Linux and macOS:

```sh
echo "sha256:$(openssl dgst -sha256 -binary records/02-s1-a-present-2.cose | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
```

It must equal the `prev` in `records/03-*.payload.json`. The same pipeline over `raw/jwks-a.json` gives the `documentHash` of record 01, and over `raw/tls-leaf-agent.example.com.der` gives `tlsCertFingerprint`.

The time-stamp token covers checkpoint 2:

```sh
openssl ts -verify -digest "$(openssl dgst -sha256 -r checkpoint-2.cose | cut -d' ' -f1)" \
  -in anchors/checkpoint-2-tsa-token.tsr -CAfile trust/tsa-root.pem -untrusted trust/tsa.pem
```

It prints `Verification: OK`. It verifies only because you chose to trust `trust/tsa-root.pem`: strict offline anchor verification does not exist.

## Verify with a CBOR reader

Walking the chain needs no COSE library. Each record is a tag 18 array whose third element is the payload, which is JSON:

```python
import cbor2, json
payload = json.loads(cbor2.loads(open("records/03-s1-a-present-3.cose", "rb").read()).value[2])
print(payload["prev"])
```

The same reader shows the encoding rule: `cbor2.dumps(item, canonical=True)` gives back the exact bytes of every record here.

## Verify the signatures with COSE

The records, the watch declarations, the checkpoint, the signed rotation and each cosignature are `COSE_Sign1` with EdDSA (Ed25519). The protected header carries `kid`; the keys are in `witness-keys.json`, `agent-keys.json` and `trust/cosigners.json`. With pycose, pin the versions: pycose 1.1.0 works with `cbor2<6`, and with cbor2 6.x it fails to decode with `TypeError: Bytes cannot be decoded as COSE message`.

```sh
pip install "pycose==1.1.0" "cbor2<6"
```

```python
import base64, json
from pycose.messages import Sign1Message
from pycose.keys import OKPKey
from pycose.keys.curves import Ed25519
keys = {k["kid"]: k for k in json.load(open("witness-keys.json"))["keys"]}
x = base64.urlsafe_b64decode(keys["w-rec-1"]["x"] + "==")
msg = Sign1Message.decode(open("records/01-s1-a-present-1.cose", "rb").read())
msg.key = OKPKey(crv=Ed25519, x=x)
print(msg.verify_signature())  # True
```

Each countersign set in `anchors/` is a CBOR array of byte strings. Each byte string is one `COSE_Sign1`, one per cosigner, over the ASCII bytes of the `checkpointHash`. Two of the three cosigners in `trust/cosigners.json` signed it.

## Level 2

Replacing only the bytes of the unprotected header item in `level2/01-with-receipt.cose` with `a0` gives back the exact bytes of `records/01-s1-a-present-1.cose`, so the `recordHash` is the same. The receipt is an RFC 9942 inclusion receipt: `vds` 1 (`RFC9162_SHA256`), a detached payload, and an inclusion proof for leaf 0 of the 27 Level 1 records. `level2/checkpoint.cose` is signed by `w-receipt-1`, and its `head` is the Merkle root.

## What the asOf answer shows

- **keys.json, key A:** observed since 12-01 00:00:05, last confirmed 12-03 06:02:20, first absent after at 18:03:00. One gap (the two `unavailable` checks, merged), two missed-check intervals (the consecutive pair is one interval), two observation conflicts (the `absent` at 03:00 and the one at 06:02:20, at the endpoint), and both Loss declarations in `lossDeclaredLater`, the second with `corrects`. Its latest cited record is a Loss declaration, so its anchors come from checkpoint 2.
- **keys.json, key B:** observed since `2026-12-02T20:02:00.250+02:00`, written as in the record. The Rotation from A in `rotations`, the Rotation to C in `conflicts`. The observation at decision is met and cited, with an age of `PT39S`. Anchors from checkpoint 2.
- **directory, key B:** the declared interval and tolerance copied as written (`PT60M`, `PT300S`), one missed-check interval, no checks after `endedAt`. Its latest cited record is in checkpoint 1, so its only anchor is the countersign set from before the decision.
- **evaluation:** `profileHash` is `sha256:toJ7_qQ0CjASXLvJ9IeVi3bSDtDH-RAK8j5GKzHzIlE`, the SHA-256 of the JCS form of the example profile. Ages are written in the canonical form, rounded down to a whole second (`PT39S`, `PT20H57M40S`, `PT2H29M50S`).

## Cases that must fail

| File | Why it fails |
| --- | --- |
| `negative/records/tampered-at-decision.cose` | One payload byte changed: the signature fails and its hash no longer matches the chain |
| `negative/records/non-shortest-tag.cose` | Record 01 with tag 18 written as `d8 12`: same content and a valid signature, but not the shortest form, so a verifier rejects it |
| `negative/watch/short-interval-no-tolerance.cose` | A signed, schema-valid watch declaration with a `PT5S` interval and no tolerance: the default would round down to zero, so a verifier rejects it |
| `negative/payloads/unavailable-with-fingerprint.json` | An `unavailable` Observation with a key fingerprint: the schema rejects it |
| `negative/profiles/unknown-field.json` | A misspelled field: the closed profile schema rejects it |
| `negative/profiles/window-with-false-flag.json` | A decision window with the requirement set to false: the schema rejects it |
| `negative/profiles/schema-inside-class.json` | `$schema` inside a decision class: the schema rejects it |
| `negative/profiles/duplicate-class-name.json` | Two classes with the same name: the schema accepts it, and `check-class-names.py` rejects it |

## Class names

JSON Schema cannot say that two decision classes must not share a name, so that check lives outside the schema. `check-class-names.py` is a reference for that one rule. It is not listed in `bundle.json`, because it is not evidence, and it does not check the rest of a profile.

From this directory:

```sh
python3 check-class-names.py ../profile-example.json
python3 check-class-names.py negative/profiles/duplicate-class-name.json
```

The first prints `ok` and exits 0. The second names the repeated class and exits 1.

## Choices made only for these vectors

These are not defined by the spec; they are one way to do it, for testing:

- the layout of `witness-keys.json`, `trust/cosigners.json`, `bundle.json` and `decision-record.json`;
- the countersign set as a CBOR array of `COSE_Sign1` byte strings over the `checkpointHash` string, the encoding now specified under Anchors in the spec;
- the evaluation grade names: `authorization` is the first mode in the profile's `acceptedModes` that the pair's Rotations show, or `none`; `time` is `anchored` when the checkpoint has at least `minAnchors` anchors;
- the content type `application/json` in the protected header.
