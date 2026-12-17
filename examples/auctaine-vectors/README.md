# Vectors for the Auctaine sign-in audit profile

**TEST KEYS ONLY.** Every key, certificate and time-stamp authority here was generated for these vectors. Never trust them for anything real. They are not the keys in [`../test-vectors/`](../test-vectors/).

These files are a separate example for [`../auctaine-sign-in-audit.json`](../auctaine-sign-in-audit.json). The v0.2 vectors stay the spec suite. Nothing here relabels them.

These vectors cite `sha256:rNelvzmc--os8GG9wOnD29QJ5g5s_n3TSQ-z68fpMTE`. That is the profile from commit `78647f8`, `sha256:2-IA6anBgcZTbtX9V5XxayJ3QCenoywTpbyjGv_ULMM`, plus two sentences in the description: the high-consequence class needs a reading a minute or less before the decision, and an anchor may be obtained after the decision. The earlier draft hashed to `sha256:3iVW88kjnjiEdJVRF6eBHq0OHDMtc51iW8bMB4VIu-0`. This set does not use that draft. The signed records are the same bytes as the set checked against `2-IA6...`.

## What the witness saw

One witness (`https://witness.example.org`, with its own test keys) watches one identity provider (`https://idp.example.com`). The provider is an example. It is not Entra ID, Okta, or Google.

The adapter `auctaine-oidc-keys` reads the discovery document and then requests the `jwks_uri` it names. `raw/discovery.json` is that first document. The watch and every observation use `sourceUri` `https://idp.example.com/oauth2/v1/keys`, the address the adapter requests. That address redirects, and `finalUri` is where the request ended: `https://cdn.idp.example.com/oauth2/v1/keys`. A later fetch can end at a different CDN address, which is why the record stores `finalUri` instead of treating the CDN host as the source. `documentHash` is the SHA-256 of `raw/jwks.json`, the body received after the redirect. Repeating the read means requesting `sourceUri`, following the redirect, and hashing that body. The discovery document is not the hashed body. `keyFingerprint` is the JWK thumbprint of the one P-256 key in the key set. The adapter version on these records is `0.0.0-test`. A real record carries the release that produced it. The profile does not pin that version.

The watch is declared at `PT5M` with no explicit tolerance, so the default tenth applies: `PT30S`. Observations at 14:45, 14:50 and 14:55 sit on that schedule. The observation at 14:59:20 does not. The check after 14:55 was due at 15:00. The 14:59:20 reading was placed 40 seconds before the high-consequence decision so that decision has an observation inside its one-minute window. A watch at `PT5M` does not, by itself, satisfy that window. The first observation's TLS leaf differs from the other three. A CDN may present a different leaf. The field records the leaf that was presented.

There is no rotation fact. Authorization on both answers is `none`.

The fifth record is a timestamp fact over record 04. The checkpoint covers all five records and carries both anchor types the profile accepts: a test TSA token and a countersign set of 2 of 3. The test TSA uses the clock of the machine that built the files, so those anchors are later than the decisions. An anchor may postdate `asOf`. The observation ages below use the fetch times, not the anchor times.

## The two decisions

Both cite record 04 (`fetchedAt` `2026-12-16T14:59:20Z`).

| File | Decision | Age | What the profile asks | Result |
| --- | --- | --- | --- | --- |
| `asof-high-consequence.json` | `2026-12-16T15:00:00Z` | `PT40S` | at most `PT1M`, and an observation inside that minute | met |
| `asof-routine.json` | `2026-12-16T15:04:00Z` | `PT4M40S` | at most `PT10M` | met, and the one-minute rule does not apply |

The same age at `15:04:00Z` is outside the high-consequence minute. `decision-high-consequence.json` and `decision-routine.json` are the relying party's citations, each `recordHash` plus a location.

## Check

From this directory, with `cbor2`, `jsonschema`, and `cryptography` installed:

```sh
python3 check.py
```

It prints `ok` and a count. OpenSSL checks the two time-stamp tokens:

```sh
openssl ts -verify -digest "$(openssl dgst -sha256 -r records/04-present-1459.cose | cut -d' ' -f1)" \
  -in anchors/record-04-tsa-token.tsr -CAfile trust/tsa-root.pem -untrusted trust/tsa.pem
openssl ts -verify -digest "$(openssl dgst -sha256 -r checkpoint.cose | cut -d' ' -f1)" \
  -in anchors/checkpoint-tsa-token.tsr -CAfile trust/tsa-root.pem -untrusted trust/tsa.pem
```

Each prints `Verification: OK` because you chose to trust `trust/tsa-root.pem`.

A record hash is the SHA-256 of the `.cose` file, in base64url without padding. Record 01:

```sh
echo "sha256:$(openssl dgst -sha256 -binary records/01-present-1445.cose | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
```

That value is `prev` in `records/02-present-1450.payload.json`. The `.payload.json` files are a readable copy. The signed payload is the JCS form of the same object.
