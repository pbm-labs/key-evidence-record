# Vectors for the Auctaine sign-in audit profile

**TEST KEYS ONLY.** Every key, certificate and time-stamp authority here was generated for these vectors. Never trust them for anything real. They are not the keys in [`../test-vectors/`](../test-vectors/).

These files are a separate example for [`../auctaine-sign-in-audit.json`](../auctaine-sign-in-audit.json). The v0.2 vectors stay the spec suite. Nothing here relabels them.

The profile's hash is unchanged: `sha256:2-IA6anBgcZTbtX9V5XxayJ3QCenoywTpbyjGv_ULMM`.

## What the witness saw

One witness (`https://witness.example.org`, with its own test keys) watches one identity provider (`https://idp.example.com`). The provider is an example. It is not Entra ID, Okta, or Google.

The adapter `auctaine-oidc-keys` reads the discovery document and then the `jwks_uri` it names:

- discovery: `https://idp.example.com/.well-known/openid-configuration` (`raw/discovery.json`)
- `jwks_uri`: `https://idp.example.com/oauth2/v1/keys`
- `finalUri`, after the redirect: `https://cdn.idp.example.com/oauth2/v1/keys`

`documentHash` is the SHA-256 of `raw/jwks.json`, the key set that was fetched. `keyFingerprint` is the JWK thumbprint of the one P-256 key in that file. The adapter version on these records is `0.0.0-test`. A real record carries the release that produced it. The profile does not pin that version.

The watch is declared at `PT5M` with no explicit tolerance, so the default tenth applies: `PT30S`. Four present observations, five minutes apart, then one forty seconds before the high-consequence decision. The first observation's TLS leaf differs from the other three. A CDN may present a different leaf. The field records the leaf that was presented.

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
