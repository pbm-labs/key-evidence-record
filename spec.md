# Key Evidence Record v0.2: draft for review

Status: draft v0.2, 2026-12-12. Supersedes [v0.1](https://github.com/pbm-labs/key-evidence-record/tree/v0.1) and [v0](https://github.com/pbm-labs/key-evidence-record/tree/v0); see [Changes from v0.1](#changes-from-v01).

A Key Evidence Record is the signed record that a witness issues about a key it observed at a source.

## Terms

| Term | Meaning |
| --- | --- |
| Witness | The party that observes keys at third-party sources, without their cooperation, and signs records about them. It is the Issuer in SCITT (Supply Chain Integrity, Transparency, and Trust) terms |
| Witness operator | The organization that runs a witness. It is named in the witness key set |
| Record | A SCITT Signed Statement that carries one fact |
| Fact | One typed piece of evidence: Observation, Rotation, Timestamp, Holder relation or Loss declaration |
| Watch declaration | The configuration of one watch, signed by the witness and published outside the records: source, declared check interval, start and end |
| Evaluation profile | A policy chosen by the party that queries. It reads facts and returns grades, and it never writes to the log |
| Adopter profile | A description, written by each adopter, of which facts, fields and source formats its use requires. See [Profiles](#profiles) |
| Anchor | Evidence, outside the witness, that a checkpoint existed by a time. A checkpoint can have several anchors of different types next to it |
| Anchor backend | The external place that issues an anchor, of any type listed under [Anchors](#anchors) |
| Checkpoint cosigner | A party that signs a witness checkpoint. In that role it adds time evidence only; what it observes as a witness in its own right is recorded in its own Observations |
| Evidence store | The place where raw responses are kept, chosen by the client |
| Format adapter | The code that reads a source format (a key directory, a DID document, a certificate) and derives key fingerprints from the raw response |

## Scope and boundary

A Key Evidence Record proves that an independent witness saw a key at a source at a given time. It does not prove that the key's holder authorized that key.

Three kinds of evidence are kept as separate facts and never merged into one trust grade:

- **Predecessor proof:** the previous key signed the transition to the next one. It is recorded as a Rotation fact with mode predecessor-signature.
- **Registry observation:** a registry or directory lists the new key for the identity. It is recorded as a Rotation fact with mode registry-endorsement.
- **Witness observation:** an independent witness saw the key at the source at a time. It is recorded as an Observation fact.

They can support each other. A witness receipt or a Timestamp never raises authorization; an outside receipt for the same record raises the time axis only. A query returns the facts and, separately, one grade per axis (authorization, time) as chosen by an evaluation profile, never a yes or no and never a combined score.

The record covers key evidence: keys and the certificates that carry them. Other observed items are an open point (10).

Out of scope: verdicts, authorization decisions and delegated authority. Those stay with the consumer.

## Envelope and receipt

Each record is a SCITT Signed Statement signed by the witness, as defined in RFC 9943, using COSE (CBOR Object Signing and Encryption). A Transparent Statement adds a COSE Receipt as defined in RFC 9942. Both are Proposed Standards published in June 2026.

| Element | In a Key Evidence Record | Defined by |
| --- | --- | --- |
| Signed Statement | `COSE_Sign1` signed by the witness | RFC 9943 |
| Issuer (`iss`) | Witness identifier, in the protected header CWT claims | RFC 9943 |
| Subject (`sub`) | Identifier of the identity whose key is observed, as an absolute URI (see [Subject](#subject)) | RFC 9943 |
| `kid`, `x5t` or `x5chain` | Witness statement-signing key, in the protected header, since the unprotected header is emptied; at least one of the three is present | RFC 9943, Section 5.1.1.1 and Section 6 |
| Payload | One fact as a JSON object canonicalized with JCS (RFC 8785); see [Facts and payload](#facts-and-payload) | This spec; RFC 9943 leaves the payload form to the implementation |
| Receipt | Level 2: `COSE_Sign1` from a transparency log with a Merkle inclusion proof (`RFC9162_SHA256`) | RFC 9942 |
| Transparent Statement | Level 2: the record with one or more receipts in its unprotected header | RFC 9943 |

SCITT covers the envelope and the receipt. The fact types and their fields are defined here and need a published media type.

A record can carry several receipts, one per transparency service. An outside party that logs the same record adds its receipt next to the witness's, and an evaluation profile can read that as independent time evidence. It does not change the authorization grade.

**Conformance levels.** Both levels use the same payload, so a record issued at Level 1 can be registered with a transparency service later without being reissued.

- **Level 1:** records hash-chained to each other (each one carries the hash of the previous in the `prev` field, as defined under [Hashes and identifiers](#hashes-and-identifiers)), with signed checkpoints, meaning chain heads, anchored at intervals. A record is timestamped by the first anchored checkpoint that covers it. No transparency log is needed.
- **Level 2:** Level 1 plus a Merkle log and SCITT receipts from a transparency service, run by the witness or by a third party. Inclusion proofs become logarithmic instead of walking the chain. The Merkle leaf is the Level 1 record bytes, with the unprotected header empty. The receipt is an RFC 9942 inclusion receipt (`RFC9162_SHA256`) with a detached payload. The Level 2 checkpoint `head` is that Merkle root, written as a `sha256:` hash.

## Subject

`sub` is an absolute URI (RFC 3986): an agent URI, a DID, or an https URI. A domain name is written as the https URI of its origin with an empty path, for example `https://example.com`. Before it is signed it is normalized: scheme and host in lower case, default port removed, no fragment, percent-encoding normalized (RFC 3986 section 6.2.2). A DID is used as written by its method. The spec does not claim that two forms name the same identity. A binding between forms is something a witness can observe and record, and a profile says which form its consumers query.

## Hashes and identifiers

Every hash is written as an algorithm identifier, a colon and the digest encoded in base64url without padding (RFC 4648 section 5), for example `sha256:bWUeQvVFV-5MRJpWa5HQiZzJ4WxDxu9plTPr_peFq3s`. The same encoding is used for JWK thumbprints (RFC 7638), so one rule covers every hash field. SHA-256 is the baseline: every witness emits it and every verifier supports it. SHA-512 is allowed wherever a hash is named. A verifier that meets an algorithm it does not support reports that check as not checked, never as valid. Log receipts stay SHA-256, as RFC 9162 defines them.

A record's hash (`recordHash`) is the SHA-256 of the record encoded as a CBOR tag 18 item, the tag RFC 9052 assigns to `COSE_Sign1` and RFC 9943 (Section 6.1) requires for a Signed Statement (so the bytes start `d2 84`), with definite lengths and the shortest form for every integer, length and tag number (RFC 8949, Section 4.2.1), and with its unprotected header as the empty map (`0xa0`), as RFC 9943 (Section 6.3) requires of a Signed Statement before registration. Receipts added later at Level 2 therefore do not change it: to derive the hash from a record that carries receipts, replace only the bytes of the unprotected header item with `a0` and leave every other byte unchanged. At Level 1 a record carries no receipts, so its `recordHash` is the SHA-256 of the record as stored. A verifier rejects a record whose bytes, after that replacement, do not follow this encoding, since its hash could not be reproduced. `prev` is the `recordHash` of the witness's previous record. In the first record of a witness's chain, and only there, `prev` is `null`.

`documentHash` is the hash of the response body as received from the source. `keyFingerprint` is the JWK thumbprint (RFC 7638, SHA-256) of the public key, computed from its JWK form whatever format the source uses, so the same key has the same fingerprint in a JWKS, a DID document or a certificate. For an AKP key the thumbprint covers `alg`, `kty` and `pub` (RFC 9964, Section 6). `keyFingerprint` is always SHA-256, even where other hashes add SHA-512, so one key never has two fingerprints. For a key type with no registered JWK form, `keyFingerprint` is the SHA-256 of its SubjectPublicKeyInfo and the Observation sets `keyFingerprintKind` to `spki`; otherwise `keyFingerprintKind` is `jwk-thumbprint` or absent.

## Facts and payload

Five fact types, with no order among them. Every payload carries `version` (the string `"0.2"`), `type`, `subject` (equal to the record's `sub`), `recordedAt` (the witness's clock) and `prev` (hash of the witness's previous record). Facts read from a source also carry `sourceUri` and `fetchedAt`, the time the witness sent the request. The response reflects the source at some instant between `fetchedAt` and `recordedAt`: a rule that needs an observation to be at least that recent uses `fetchedAt`, and a claim that something was seen by a time rests on `recordedAt` and the anchor. Times are RFC 3339 date-time strings; a leap second (`:60`) is not accepted. Readers ignore unknown fields. A machine-readable form is in [`schema/ker-v0.2.schema.json`](schema/ker-v0.2.schema.json): its root validates fact payloads, and the other objects (checkpoint, anchored checkpoint, citation, watch declaration, `asOfAnswer`, `evaluation`) are validated against `ker-v0.2.schema.json#/$defs/<name>`; field values are written in lower case with hyphens, for example `predecessor-signature`.

| Fact | Fields | Rule |
| --- | --- | --- |
| Observation | `keyFingerprint` (the key's fingerprint, see [Hashes and identifiers](#hashes-and-identifiers)), `documentHash` (algorithm and digest), `status`: present, absent or unavailable with a reason. Optional: `watchDeclarationHash`, `tlsEvidenceHash`, `directoryResponseSignature` (`created`, `expires`, `signatureHash`), `cacheHeaders`, `adapter` (name and version), `finalUri` and `httpStatus`, `tlsCertFingerprint`, `certificate` (see below) | Five fields reproduce an observation: subject, key fingerprint, source URI, document hash, fetch time (`fetchedAt`). The unit is the (source, key) pair, not the key alone |
| Rotation | `mode`: predecessor-signature, registry-endorsement, administrator-approval or observed-only; `predecessorKey`, `successorKey`, `proofHash`, `proofChecked`: yes, no or not attempted | The witness records which proof it saw and whether it checked it. That is the witness's word, so a verifier re-checks the proof itself against `proofHash`. observed-only means no proof |
| Timestamp | `timestampType`: timestamp authority, public chain, separate archive, checkpoint cosigner, qualified electronic time stamp (eIDAS) or none (schema values in lower case with hyphens, for example `qualified-electronic-time-stamp`); `issuer`, `timestampedAt`, `timestampedHash`, `receiptHash` | A Timestamp never raises the authorization grade |
| Holder relation | `witnessIndependentOfHolder`, `holderCooperated` (the holder took part in producing this evidence, for example by requesting the watch or supplying a proof, beyond publishing the key), `observationHash` (the `recordHash` of the Observation it describes) | Describes the observation, does not grade it |
| Loss declaration | `keyFingerprint` (the key declared lost), `declarer`, `declaredAt`, `claimedEffectiveFrom`, `countersigner`, `evidenceHash`, `provenance`: observed or supplied | Never withdrawn. A correction is a new fact with `corrects` pointing at the earlier one |

**Watch declaration.** Each watch publishes its declared check interval in advance, as a configuration document signed by the witness (a `COSE_Sign1` whose hash is computed like `recordHash`, with `version`, `sourceUri`, `subject`, `declaredInterval` as an ISO 8601 duration, an optional `tolerance` (also a duration, shorter than `declaredInterval`; without it, a tenth of `declaredInterval`), `startedAt` and optional `endedAt`), kept outside the records and re-signed when it changes. Each Observation made under a watch carries `watchDeclarationHash`, the hash of the declaration in force, so every version that was relied on is tied to the log and anchored with it; a declaration re-signed later cannot change what earlier Observations point to. A verifier rejects a declaration whose `tolerance` is not shorter than `declaredInterval`, since such a tolerance would hide skipped checks. Because each check is counted from the previous Observation, the watch promises that no time between two consecutive Observations of the source exceeds `declaredInterval` plus `tolerance` without showing as a missed check. While the source is available, a profile's `maxObservationAge` for watched sources should be at least that; during an outage the witness keeps checking and records unavailable Observations, so no check is missed but the observation age keeps growing, and `gaps` shows that time. A witness whose scheduler can run late by more than a tenth of the interval, or that uses a short interval, sets an explicit `tolerance`. A slow source does not use up the tolerance, because a check is made when the request is sent. A declaration whose `declaredInterval` is shorter than ten seconds sets `tolerance` explicitly, since the default would round down to zero, and a verifier rejects one that does not. The client sees the interval before it relies on the watch, and the `asOf` answer then shows what was achieved, as the interval and the gaps, so the two can be compared.

**Unavailable sources.** An Observation with `status` unavailable carries no `keyFingerprint` and no `documentHash`. It carries `reason`, one of timeout, dns-failure, tls-failure, http-error, connection-refused or other, and may add `reasonDetail` as free text, so that different witnesses report the same failure the same way.

**Optional Observation fields.** `adapter` names the format adapter and its version, so a verifier can re-derive `keyFingerprint` with the same code. `finalUri` and `httpStatus` record where the request ended after redirects and what the source answered. `tlsCertFingerprint` is the SHA-256 of the leaf certificate the source presented on the connection. `tlsEvidenceHash` is the hash of fuller TLS evidence (the presented chain and handshake data) that the client keeps.

**Certificate observations.** When the observed key is carried in an X.509 certificate, `keyFingerprint` is still its JWK thumbprint, so the same key keeps the same fingerprint across certificates and formats. The `certificate` object adds `spkiHash` (SHA-256 of the SubjectPublicKeyInfo), `certFingerprint` (SHA-256 of the DER certificate), `notBefore`, `notAfter` and, where seen, `issuerCertFingerprint` and `chainHash` (hash of the presented chain).

The raw response, any TLS evidence and any proof artifact stay with the client, and the record carries their hashes. In watch mode, when nobody is asking, the response goes to the evidence store that the client named when it created the watch. The store is pluggable like the anchor backend, and the witness keeps only the hash and the signed record. An altered response is detectable against the logged hash; a lost one is not.

### Example

A neutral Observation payload, before JCS canonicalization. Values are illustrative: the hashes have the real form but stand for no real record.

```json
{
  "version": "0.2",
  "type": "observation",
  "subject": "https://agent.example.com",
  "recordedAt": "2026-03-01T09:14:02Z",
  "prev": "sha256:HnsgUOMqL5wqdA3zLGiRjn7C3gshdESV4TUVdHi4D1Y",
  "sourceUri": "https://agent.example.com/.well-known/keys.json",
  "fetchedAt": "2026-03-01T09:14:00Z",
  "status": "present",
  "keyFingerprint": "sha256:bWUeQvVFV-5MRJpWa5HQiZzJ4WxDxu9plTPr_peFq3s",
  "documentHash": "sha256:ocoK-Gd6iLim1hdeRFRpkFGNsq391KZRCLFF9jrZ3Bg",
  "adapter": { "name": "example-jwks", "version": "1.0.0" },
  "finalUri": "https://agent.example.com/.well-known/keys.json",
  "httpStatus": 200,
  "tlsCertFingerprint": "sha256:Onv5nWTkZrceVKP7IzX6wl9KPWSNNxS33xCaaDJvHsc"
}
```

## Conflicts, and unavailable or changed sources

The log is append-only and never resolves a conflict. `asOf` returns the conflicting facts side by side and says that they conflict.

| Case | Recorded | `asOf` returns |
| --- | --- | --- |
| Observations of the same source disagree about a key: an Observation of the same source and key with status absent has a `fetchedAt` at or after the pair's `observedSince` and at or before its `lastConfirmedBefore`, when both are not null (two fetches, two vantage points or two witnesses). A source that lists several keys at once is not a conflict | Both Observation facts, each with its document hash and `fetchedAt` | The pair lists each such absent Observation in `conflicts`. An evaluation profile may apply a rule such as most recent wins; that is a read-side choice and is never written to the log |
| Predecessor signature and registry listing name different successors | One Rotation fact per mode | Both Rotation facts, each in the `rotations` of its successor's pair under its own mode and listed in the other pair's `conflicts`, with no merged grade |
| Source unavailable (timeout, 5xx, TLS failure) | Observation with `status` unavailable, a reason and no key fingerprint; it applies to every pair of that source | A gap, not an absence, for every pair of that source. The interval widens and the answer lists the gap |
| No observation where the watch declaration promised one | Nothing new; the watch declaration stands | A missed check, listed apart from gaps the source caused |
| Source returns different content at the same URI | A new Observation with a new `documentHash` | The interval boundary moves only if the key is missing from the new content. If the key is still listed it stays confirmed and the new hash is recorded |
| Directory lists the key no longer | Observation with `status` absent | First seen absent. Removal is not read as compromise |
| Source moves to a new URI | A new watch declaration for the new source, and new (source, key) pairs. The old pairs stay in the log | Intervals per pair, so the old and the new source are visible side by side |

The answer always states since when the pair has been observed, so that what was not seen shows up as such.

## Compromise, loss and revocation

A Loss declaration is a new fact with two times, one claimed and one observed. It never edits an earlier record.

- **Two times:** `claimedEffectiveFrom` is the declarer's claim and can be backdated. The time the witness saw the declaration cannot be backdated: it is bounded by `recordedAt` and by the anchor of the checkpoint that covers the record; `fetchedAt` says when the request was sent.
- **Query before the declaration:** `asOf` for a time T before the declaration answers from the records that existed at T. It adds `lossDeclaredLater` with both times, so the verifier sees that a later declaration says the key may have been unsafe since the claimed time.
- **What to do with it** is an evaluation profile decision. A reach-back profile, for example, flags as advisory what was signed in the window since the last checkpoint that an independent verifier confirmed before the claimed time.
- **Declarer and countersigner** are recorded as typed fields. The witness records who declared and who countersigned; it does not decide whether they were entitled to.
- **Revocation versus removal:** a key dropped from a directory is an Observation with `status` absent. It becomes a Loss declaration only when someone declares it.
- **Corrections:** a corrected declaration is a new fact that references the earlier one with `corrects`. Both stay in the log.

## Witness key rotation

The witness's own keys are themselves subjects in the same log, so a verifier can ask `asOf` about the witness as it would about anyone else.

- **Key set:** the witness publishes its keys at a stable URI, each with a validity start. The key set names the witness operator. A record's `kid` selects the key.
- **Rotation:** a witness key rotation is two linked records in the same log, since a `COSE_Sign1` carries one signature. The first is an Observation of the witness's own key set listing the new key, signed with the old key. The second, signed with the new key, is a Rotation with mode predecessor-signature whose `proofHash` is the `recordHash` of the first.
- **Separate keys:** record signing and log (receipt) signing use different keys.
- **External anchor:** each checkpoint, meaning a signed head of the log (a hash-chain head at Level 1, a Merkle tree head at Level 2), has one or more anchors from outside the witness next to it (see [Anchors](#anchors)). A checkpoint anchored before a time t shows that the records under it existed by t.
- **Witness key compromise:** the witness publishes a Loss declaration for its own key. Records anchored before the claimed compromise time keep their evidential value, because the anchor holds the checkpoint independently of the key. Records after it are unproven until re-observed by another witness.
- **Checkpoint cosigners:** a party that signs a witness checkpoint, for example another witness acting only as cosigner, gives a Timestamp of type checkpoint cosigner, which an evaluation profile may weigh. It adds time evidence only, and publishes its own key set with the same rules as a witness key set. A second witness's own observations of the same (source, key) pair are recorded as its own Observation facts.

## Anchors

A checkpoint is a `COSE_Sign1` signed by the witness's log key. Its payload carries `witness`, `head` (the hash-chain head at Level 1, the Merkle tree head at Level 2), `size` (the number of records it covers), and `issuedAt`. Its `checkpointHash` is computed like `recordHash`, over the `COSE_Sign1`. The schema defines the payload as `checkpoint`. In a bundle, `anchoredCheckpoint` carries the signed `COSE_Sign1` bytes in base64url (`checkpointCose`), so the signature can be verified, with `checkpointHash`, the decoded payload for reading, and its anchors.

`anchors` is an array next to the checkpoint, not inside it, so types combine: anchoring the same checkpoint on two backends is two entries. The checkpoint is signed once; anchors come after it. Each entry has `type`, `issuer`, `anchoredAt`, `anchoredHash` (the `checkpointHash` it covers) and `proofHash`, all required, and may carry the proof itself as `proof` (base64url), whose hash is `proofHash`.

A type defines how its proof is carried and which root it depends on. Strict offline anchor verification does not exist: every anchor verifies offline only given a root the verifier already trusts. The first types:

| Type | Carried | Root the verifier must already trust |
| --- | --- | --- |
| `tsa-token` | An RFC 3161 time-stamp token, or a qualified electronic time stamp (eIDAS), over the checkpoint hash | The time-stamp authority's certificate chain |
| `evm-receipt-proof` | A canonical CBOR map: chain id, block hash, block header, transaction, receipt, receipt proof, receipts root | The hash of the block that holds the anchoring transaction, or a header chain from that block to a block hash the verifier trusts, fetched from a source of the verifier's choosing |
| `countersign-set` | Signatures of M of N checkpoint cosigners over the checkpoint | The cosigners' published key sets |

A `countersign-set` proof is a CBOR array of byte strings, in the canonical encoding of RFC 8949 section 4.2.1. Each byte string is one `COSE_Sign1` (tag 18), with an empty unprotected header. Its payload is the ASCII bytes of the `checkpointHash` the anchor covers, written as the hash string itself, for example `sha256:…`. The protected header carries the cosigner's `kid`. The cosigners in the set are distinct, and a verifier accepts the anchor when at least M of them verify against the cosigner key sets it already trusts. `proofHash` is the hash of those CBOR bytes. The test vectors carry this encoding.

An `evm-receipt-proof` is a CBOR map in that same canonical encoding. Integer keys: `1` chain id, `2` block hash (32 bytes), `3` block header (RLP), `4` transaction (the raw signed transaction, including a type prefix when the transaction is typed), `5` receipt (the receipt encoding stored in the trie, including a type prefix when the receipt is typed), `6` receipt proof (an array of Merkle proof nodes, each a byte string), `7` receipts root (32 bytes). `proofHash` is the hash of those CBOR bytes. The transaction data carries the ASCII `checkpointHash` the anchor covers. A verifier that does not already trust the block hash, or that cannot check the Merkle proof, reports the anchor as not checked, never as valid. A test vector is in [`examples/evm-vectors/`](examples/evm-vectors/).

A Timestamp fact keeps its own `timestampType` values from v0. They correspond to anchor types as follows: timestamp authority and qualified electronic time stamp (eIDAS) to `tsa-token`; checkpoint cosigner to `countersign-set`; public chain to a chain proof such as `evm-receipt-proof`; separate archive has no anchor type yet.

The list is open. A verifier that does not know a type, or does not accept its root, reports it as not checked, never as valid. An anchor backend that gives ordering but no packaged inclusion proof needs a `tsa-token` or a `countersign-set` next to it for an offline bundle. One anchor is enough for Level 1; several of different types make the time evidence harder to dispute, and an evaluation profile decides what is sufficient.

## Offline verification

With a bundle, a verifier checks that a named witness signed a record and that the log contains it, without calling the witness's API. The bundle holds the record (with its receipt at Level 2), the witness key set up to the record's time, the checkpoint that covers it (at Level 1 with the chain segment between them), its anchor proofs where available, and the raw response.

| Check | Offline | Needs |
| --- | --- | --- |
| Record signature against the witness key valid at that time | Yes | Key set in the bundle |
| Record is covered by a checkpoint: at Level 1 by walking the hash chain, at Level 2 by the receipt's Merkle inclusion proof | Yes | Chain segment and checkpoint (Level 1), or receipt and checkpoint (Level 2) |
| Checkpoint matches an anchor | Yes, given the verifier's own root for the backend | The anchor proof in the bundle and the root its type depends on (see [Anchors](#anchors)) |
| `documentHash` equals the hash of the response body | Yes | Raw response |
| `keyFingerprint` derives from the raw response | Yes | Raw response and the format adapter named in `adapter` |
| Directory response signature, where the source signed it | Yes | Raw response, which carries the key and its created and expires times |
| Predecessor authorized the successor | Yes, in predecessor-signature mode | The signed transition held as proof. Without it the grade says so |
| The source served that content to the witness at that time | No | Trust in the witness, reduced by signed responses and by other witnesses |

The last row is what a witness receipt cannot prove offline. A record shows what the witness signed it saw, and independent witnesses are how that trust is reduced.

## asOf answer

`asOf` returns, per (source, key) pair, the interval and the facts behind it. The grades from the chosen evaluation profile come in a separate `evaluation` block, so the witness's facts can be read without them. The example is illustrative: its hashes have the real form but stand for no real record, and `profileHash` is the actual hash of [`examples/profile-example.json`](examples/profile-example.json).

```json
{
  "subject": "https://agent.example.com",
  "asOf": "2026-03-01T00:00:00Z",
  "pairs": [{
    "sourceUri": "https://agent.example.com/.well-known/keys.json",
    "keyFingerprint": "sha256:bWUeQvVFV-5MRJpWa5HQiZzJ4WxDxu9plTPr_peFq3s",
    "observedSince": "2026-01-10T00:00:00Z",
    "lastConfirmedBefore": "2026-02-28T18:14:00Z",
    "firstAbsentAfter": null,
    "declaredInterval": "PT6H",
    "gaps": [["2026-02-10T00:00:00Z", "2026-02-11T00:00:00Z"]],
    "missedChecks": [],
    "tolerance": "PT36M",
    "rotations": [{ "mode": "predecessor-signature", "proofChecked": "yes", "recordHash": "sha256:HnsgUOMqL5wqdA3zLGiRjn7C3gshdESV4TUVdHi4D1Y", "location": "https://evidence.example.com/records/0" }],
    "anchors": [{ "type": "tsa-token", "anchoredAt": "2026-02-28T18:20:00Z" }],
    "conflicts": [],
    "lossDeclarations": [],
    "lossDeclaredLater": [],
    "citations": [
      { "recordHash": "sha256:1ThNIMogSM5iUl1oBQAc73vJuihO9ZdA24lij-JJyEY", "location": "https://evidence.example.com/records/2" },
      { "recordHash": "sha256:esIm3evNaw2xdnbvtnbvwjt7rS3hLLkEcGYy4EJ21Do", "location": "https://evidence.example.com/records/1" }
    ]
  }],
  "evaluation": {
    "profile": "example-audit",
    "profileVersion": "1.0",
    "profileHash": "sha256:toJ7_qQ0CjASXLvJ9IeVi3bSDtDH-RAK8j5GKzHzIlE",
    "decisionClass": "routine",
    "pairs": [{
      "sourceUri": "https://agent.example.com/.well-known/keys.json",
      "keyFingerprint": "sha256:bWUeQvVFV-5MRJpWa5HQiZzJ4WxDxu9plTPr_peFq3s",
      "authorization": "predecessor-signature",
      "time": "anchored",
      "observationAge": "PT5H46M",
      "maxAgeInForce": "PT24H",
      "observationAtDecision": "not-required"
    }]
  }
}
```

Every field in the answer except `anchors` reflects only records that existed at `asOf`, meaning records whose `recordedAt` is at or before `asOf`; the anchors show whether that clock can be trusted. Intervals have their start before their end. `firstAbsentAfter` is `null` here because no absent observation existed by then; a later one is not read back into the answer, and only a Loss declaration is reported after the fact, through `lossDeclaredLater`. The tolerance is the default, a tenth of six hours. The last confirmation at 18:14 with a six-hour interval puts the next check after `asOf`, so no check is missed.

`pairs` has one entry per (source, key) pair with at least one Observation that existed at `asOf`. `declaredInterval`, `tolerance`, `gaps` and `missedChecks` describe the pair's source, so every pair of the same source carries the same values. A time copied from a record is written as it is there, offset and fraction included; a time the answer computes, such as the start of a missed-check interval, is written in UTC with `Z`, with a fraction only when it has one.

Each entry in `pairs`:

| Field | Meaning |
| --- | --- |
| `sourceUri`, `keyFingerprint` | The (source, key) pair the entry is about |
| `observedSince` | `fetchedAt` of the first Observation of the pair with status present; `null` if there is none |
| `lastConfirmedBefore` | `fetchedAt` of the latest Observation of the pair with status present, at or before `asOf`; `null` if there is none |
| `firstAbsentAfter` | `fetchedAt` of the first Observation of the pair with status absent after `lastConfirmedBefore`; `null` if there is none by `asOf` |
| `declaredInterval` | The interval in the watch declaration in force, when the source is watched |
| `gaps` | Intervals in which the source was unavailable. Each starts at the `fetchedAt` of an Observation of the source with status unavailable that is the source's first Observation or follows one with another status, and ends at the `fetchedAt` of the next Observation of the source with another status, or at `asOf` if there is none. Consecutive unavailable Observations form one gap, and a gap whose start is not before its end is omitted |
| `tolerance` | The tolerance in force for the watch: the declared one, or a tenth of `declaredInterval` |
| `missedChecks` | Intervals in which the watch declaration promised an observation and none was made. The first check is due at `startedAt`; each later check is due `declaredInterval` after the previous Observation of the source, of any status. A check is missed when no Observation of the source has `fetchedAt` at or before the due time plus `tolerance`, and that moment is before `asOf` and `endedAt` (if any); the interval runs from that moment to the next Observation of the source, `endedAt` (if any) or `asOf`, whichever comes first. Consecutive missed checks form one interval; the list does not count missed checks. Empty when the source is not watched |
| `rotations` | Every Rotation that names this key as successor: its citation, `mode` and `proofChecked`. A Rotation is not tied to the pair's source, so it appears in every pair of its successor key |
| `anchors` | A summary (`type`, `anchoredAt`) of the anchors of the first checkpoint that covers the record with the greatest `recordedAt` among those cited in the entry's `citations`, `rotations`, `conflicts`, `lossDeclarations` and `lossDeclaredLater`, as known when the answer is produced; the list is empty when the entry cites no record. An anchor can postdate `asOf`, and `anchoredAt` shows when it was obtained. The full entries come with the checkpoint in the bundle |
| `conflicts` | Facts that conflict with this pair (see [Conflicts](#conflicts-and-unavailable-or-changed-sources)): absent Observations of the same source and key whose `fetchedAt` is at or after `observedSince` and at or before `lastConfirmedBefore`, when both are not null, and Rotations from the same predecessor that name another successor. A non-empty list means the pair is in conflict. Each entry is a citation with a `type`: for an Observation, its `keyFingerprint` and `fetchedAt`; for a Rotation, its `mode` and `successorKey`; so a reader sees what conflicts before fetching the record |
| `lossDeclarations` | Loss declarations for this key that existed at `asOf` |
| `lossDeclaredLater` | Loss declarations for this key recorded after `asOf` whose `claimedEffectiveFrom` is at or before `asOf` |
| Loss entries | In both lists, each entry is a citation with `claimedEffectiveFrom`, `recordedAt`, `fetchedAt` where the declaration was read from a source (a supplied one has none), and `corrects` where it corrects an earlier declaration, so a reader sees which one replaces which |
| `citations` | The Observations that `observedSince`, `lastConfirmedBefore` and `firstAbsentAfter` come from, each cited once. Rotations, conflicts and Loss declarations are cited in their own lists |

The `evaluation` block:

| Field | Meaning |
| --- | --- |
| `profile` | The profile's `name` |
| `profileVersion` | The profile's `profileVersion`, for information only |
| `profileHash` | The profile's identifier: the SHA-256 of the whole profile object, `description` included, canonicalized with JCS and written like every other hash. A verifier proves which limits were in force by canonicalizing the profile object it holds with JCS, hashing the result and comparing; hashing the file's raw bytes gives a different value |
| `profileLocation` | Optional URI where the profile file can be fetched. Without it, the adopter keeps the file, and an auditor asks the adopter for it and checks it against `profileHash` |
| `decisionClass` | The `name` of the decision class applied |
| `pairs[].sourceUri`, `pairs[].keyFingerprint` | The pair evaluated |
| `pairs[].authorization`, `pairs[].time` | One grade per axis. The profile names its grades; this spec does not fix a scale. In the example, the authorization grade is the accepted mode found, and the time grade says that the profile's `minAnchors` was met |
| `pairs[].observationAge` | From `lastConfirmedBefore` to `asOf`; `null` if the pair was never confirmed |
| `pairs[].maxAgeInForce` | The decision class's `maxObservationAge`; `null` if no decision class applies |
| `pairs[].observationAtDecision` | met, not-met or not-required (see [Profiles](#profiles)) |
| `pairs[].decisionWindowInForce` | The decision class's `decisionWindow`; present when the requirement applies (met or not-met), absent when not-required |
| `pairs[].observationAtDecisionRecord` | Citation of the Observation that met the requirement; present only when met |

Every list in the answer has a fixed order, so two producers give the same answer for the same records: `pairs`, and the `pairs` of the `evaluation` block, by `sourceUri` and then `keyFingerprint`; `gaps` and `missedChecks` by start time; `lossDeclarations` and `lossDeclaredLater` by `recordedAt` and then `recordHash`; `rotations`, `conflicts` and `citations` by `recordHash` and then `location`; `anchors` by `anchoredAt` and then `type`. Strings are compared by Unicode code point (not UTF-16 code units) and times as instants. The order of `rotations` says nothing about time.

A duration the witness computes, such as `observationAge` or the default tolerance, is written in whole seconds as `PT#H#M#S`, with zero parts left out, hours not carried into days, and `PT0S` for zero; a tenth of the declared interval is rounded down to a whole second, and so is `observationAge`, since times can carry fractions of a second. A duration copied from a watch declaration or a profile is written as it is there. Durations are compared by value, so `PT5H46M` and `PT346M` are equal.

The answer and the `evaluation` block are in the payload schema as `$defs/asOfAnswer` and `$defs/evaluation`.

A consumer cites a record with a citation: `recordHash` and `location`, plus `receiptHash` where a Level 2 receipt exists. Every reference to a record in the answer is a citation. The `recordHash` works at both levels. `location` is a URI for where the record is kept: the client's evidence store, a content-addressed URI, or a read-only endpoint of the witness. A verdict, a journal entry or a log carries the citation, and a verifier fetches the record later and checks it against the hash, so the store does not need to be trusted. The spec does not hold the evidence itself. The evaluation profile reads facts and never writes to the log.

## Profiles

Each adopter writes its own adopter profile, as a JSON file checked by [`schema/profile-v0.2.schema.json`](schema/profile-v0.2.schema.json); [`examples/profile-example.json`](examples/profile-example.json) is a neutral worked example, and the profile the `asOf` example evaluates against. One file can serve both roles: its adopter part says what records a use needs, and its evaluation part (minimums per axis, decision classes) says what a consumer accepts. A profile names itself (`name`, `profileVersion`, and an optional free-text `description`) and the record version it targets (`kerVersion`), and states which fact types it uses (`facts`), which optional fields it requires of an Observation (`requiredObservationFields`), which source formats and format adapters it reads (`sourceFormats`), which subject form its consumers query (`subjectForms`: https-origin, did or agent-uri), which anchor types it accepts (`anchorTypes`), the widest declared interval it accepts (`maxDeclaredInterval`), and the minimum it accepts on each axis (`axes`; for example: time must be anchored, with `minAnchors`; authorization may be none, with `allowNone`, as long as the answer says so, and `acceptedModes` lists the authorization modes it accepts). A profile can set a maximum observation age per class of decision (`decisionClasses`, at least one when present, each with a non-empty `name` and a `maxObservationAge`). The evaluation then records, for each pair, the age achieved (`observationAge`, from the last confirmation to the time asked) and the limit in force (`maxAgeInForce`). A watch with a declared interval can meet routine decisions, and a profile can require an observation at decision time where the stakes call for it.

`requiredObservationFields` applies to an Observation with status present or absent. An Observation with status unavailable meets the profile by carrying its `reason`; it may carry `finalUri`, `httpStatus` or `tlsCertFingerprint` when it has them, such as `httpStatus` with reason http-error, where the source answered, or `tlsCertFingerprint` with reason tls-failure, where a certificate was presented, but a profile cannot require them of it. `watchDeclarationHash` is the exception, because it does not depend on reaching the source: a profile that requires it requires it of every Observation made under a watch, unavailable ones included.

A decision class that sets `requireObservationAtDecision` to true also sets `decisionWindow`, a positive duration, and a `decisionWindow` without the requirement set to true is rejected. The requirement is met when an Observation of the pair with status present or absent, among the records that existed at the time asked, has `fetchedAt` in the closed interval from T minus `decisionWindow` to T, where T is the time asked; an Observation with status unavailable does not meet it. An absent Observation meets it because the requirement is about having looked at the source at decision time, not about what was found: the absence shows in `firstAbsentAfter` and in the grades. The evaluation reports met, not-met or not-required, and cites the Observation that met it.

Decision class names are unique within a profile, so the limit in force is never ambiguous, and a verifier rejects a profile in which two classes share a name. JSON Schema cannot express uniqueness of a field across the items of an array, so this check is made outside the schema. A reference script for this one check is [`examples/test-vectors/check-class-names.py`](examples/test-vectors/check-class-names.py). It is not a verifier for the rest of the spec.

A profile is policy, so it is read strictly: a verifier rejects a profile with fields this spec does not define, because a misspelled optional field would otherwise drop a limit without notice. The profile schema is closed at every level and cannot be extended by a referencing schema. It accepts `$schema` at the top level and properties starting with `x-` at any level, which readers ignore and which `profileHash` still covers. An `x-` copy of a real field, such as `x-maxObservationAge`, is ignored too: it sets no limit. Payloads stay open, and their readers ignore unknown fields.

A profile narrows this spec; it never changes a field's meaning or adds a status value. The payload JSON Schema can be narrowed the same way, by an adopter schema that references it and adds constraints.

## Open points

1. **Level 2 log.** A witness-run Merkle log (RFC 9162) that issues COSE receipts and anchors its tree head, versus submitting records to a third-party SCITT transparency service. Level 1 does not depend on it. Some anchor backends give ordering and a running hash but not Merkle inclusion proofs.
2. **Payload media type and field names.** They are defined in this spec, in canonical JSON (RFC 8785), and need to be published after review, as an Internet-Draft or a repository spec.
3. **Anchor proof packaging.** The `countersign-set` and `evm-receipt-proof` encodings are specified under [Anchors](#anchors). Which further types to describe remains open.
4. **What the log holds.** Hashes and anchors only, or full records. The client keeps the raw response. In watch mode the client names the evidence store when it creates the watch, and the store is pluggable like the anchor backend. What happens when no store is named is open.
5. **Client-supplied facts.** Whether the witness accepts Rotation proofs and Loss declarations the client already holds, marked `supplied`.
6. **Subject bindings across formats.** How a witness records an observed binding between two forms of the same identity (for example an agent URI and a DID).
7. **Cadence and polling etiquette** for each source spec. The watch declaration publishes the declared interval; what interval is polite for each source is open.
8. **Witness independence from the relying party.** The key set now names the witness operator, so an evaluation profile can weigh it. Whether to add a typed field for the relationship between the operator and the relying party is open.
9. **Versioning.** From v0.1 the core field names stay stable and change only with a version bump; readers ignore unknown fields. A record signed under an earlier version stays valid, because its hash covers the signed bytes, so a change costs readers support for more than one version and invalidates nothing. The media type is fixed after review: production citations should wait for v1, and a citation-only pilot can use the current version with the `version` field.
10. **Observed items other than keys.** Whether the record should cover items that carry no key, such as a DNS record that points to a key source. Decided only if an adopter asks for it; until then the scope stays key evidence.
11. **Response time.** Whether an Observation should also carry `receivedAt`, the time the response arrived, next to `fetchedAt`, the time the request was sent.

## Changes from v0.1

Fact payloads are unchanged; only the `version` string is now `"0.2"`, so a v0.1 payload does not validate against the v0.2 schema and is checked against the v0.1 schema at tag `v0.1`. Observation `status` keeps present, absent and unavailable. The other changes are in the record encoding rule, the watch declaration, anchors, the profile, the evaluation and the `asOf` answer.

- `recordHash` is defined byte for byte, and a verifier rejects a record whose bytes, after that replacement, do not follow the encoding: a CBOR tag 18 `COSE_Sign1`, definite lengths, shortest forms (RFC 8949, Section 4.2.1), unprotected header as the empty map; with receipts, only the unprotected header bytes are replaced. Checkpoint and watch declaration hashes follow the same rule. The witness key identifier (`kid`, `x5t` or `x5chain`) is in the protected header.
- Watch declaration: `version` is `"0.2"`, and an optional `tolerance` is added, shorter than `declaredInterval` and a tenth of it when absent.
- Anchors: an optional `proof` field carries the proof itself in base64url, as the text already allowed; its hash is `proofHash`. A `countersign-set` proof is a CBOR array of `COSE_Sign1` byte strings, each over the ASCII `checkpointHash`. An `evm-receipt-proof` is a canonical CBOR map of the transaction, the receipt, the Merkle proof and the block header.
- Schemas: renamed to `ker-v0.2.schema.json` and `profile-v0.2.schema.json`; the v0.1 schemas stay at tag `v0.1`. The payload schema now also describes the `asOf` answer and the `evaluation` block, as `$defs/asOfAnswer` and `$defs/evaluation`.
- Test vectors are added in [`examples/test-vectors/`](examples/test-vectors/): 27 signed records on one chain, two checkpoints with their anchors (a countersign set and a time-stamp token), the raw responses, a Level 2 record, the `asOf` answer these records produce, a decision record citing one of them, a bundle manifest and cases that must fail. They exercise the encoding rule, the watch tolerance, the conflict cases and the evaluation, and every check runs offline on those bytes. Test keys only.
- Profiles are closed: the profile schema rejects unknown fields at every level and cannot be extended by a referencing schema; it accepts `$schema` and `x-` properties, and an `x-` copy of a real field sets no limit. A verifier rejects a profile with unknown fields. `kerVersion` must be `"0.2"`, so a v0.1 profile does not validate. `decisionClasses`, when present, has at least one class, and class names are non-empty and unique within a profile; uniqueness is checked by the verifier. `requiredObservationFields` applies to an Observation with status present or absent, except `watchDeclarationHash`, which a profile requiring it requires of every Observation under a watch; an unavailable Observation may still carry a field such as `httpStatus` when it has one.
- `requireObservationAtDecision` set to true needs `decisionWindow`, and a window without it is rejected. An Observation with status present or absent fetched in the closed interval from T minus the window to T meets it.
- The `evaluation` block identifies the profile by `profileHash` (with `profile`, `profileVersion` and an optional `profileLocation`); each pair carries `sourceUri` and `observationAtDecision`, plus `decisionWindowInForce` and a citation in `observationAtDecisionRecord` where they apply.
- The `asOf` answer defines each field in a table, and a record exists at `asOf` when its `recordedAt` is at or before it; the decision window counts only such records. Every list in the answer has a fixed order. A Rotation appears in every pair of its successor key. `fetchedAt` is the time the witness sent the request, and leap seconds are not accepted. `gaps` merge consecutive unavailable Observations; `citations` holds the Observations behind `observedSince`, `lastConfirmedBefore` and `firstAbsentAfter`; computed durations have one written form, and the default tolerance is rounded down to a whole second, so intervals under ten seconds declare their tolerance. An observation conflict is an absent Observation between `observedSince` and `lastConfirmedBefore`; a source that lists several keys is not a conflict. Open point 11 added. The answer has one pair per (source, key) with an Observation at `asOf`; source fields repeat in each pair of the source; copied times keep their written form and computed times are UTC; anchors can postdate `asOf`, and they come from the checkpoint that covers the latest record the entry cites in any list. Observation conflicts include the endpoints; `observationAge` is rounded down to a whole second; a gap of zero length is omitted; a declaration with an interval under ten seconds and no tolerance is rejected. `gaps` and `missedChecks` are intervals; missed checks allow for the watch's tolerance, consecutive ones form one interval, and the boundary is strict, so no interval has zero length. `rotations`, `conflicts`, `lossDeclarations` and `lossDeclaredLater` are lists; conflict entries are typed, so a conflicting Rotation can be listed; Loss entries carry `corrects`; every reference to a record is a citation.
- Durations are weeks alone, or days, hours, minutes and seconds; years, months and weeks mixed with other units are no longer accepted.
- The profile section names each profile field, and the examples use hashes of the real form.

## Changes from v0

Renamed: the Timestamp type other witness is now checkpoint cosigner. Changed type: `version` is a string. Redefined: `keyFingerprint` is the JWK thumbprint (SHA-256), or the SPKI hash for key types with no JWK form, marked by `keyFingerprintKind`; and `holderCooperated` now means taking part beyond publishing the key. The v0 optional raw response stays with the client and is identified by `documentHash`. Observation `status` keeps present, absent and unavailable. v0 readers parse v0.1 payloads but must not compare `keyFingerprint` values across versions; the illustrative `asOf` example changed shape.

- Watch declaration: each watch publishes its declared interval in advance, signed outside the records; Observations carry `watchDeclarationHash`; the conflicts table adds the missed-check case.
- Observation: optional `adapter`, `finalUri`, `httpStatus`, `tlsCertFingerprint`, `tlsEvidenceHash`, `certificate` and `watchDeclarationHash`; `directoryResponseSignature` and `cacheHeaders` named; `unavailable` carries no fingerprint, applies to every pair of its source and gives a `reason` from a base list.
- Loss declaration names the key with `keyFingerprint`; Holder relation names its Observation with `observationHash`.
- Timestamp: the type other witness is renamed checkpoint cosigner; its values map to anchor types.
- Anchors: an open, typed array next to the checkpoint (first types `tsa-token`, `evm-receipt-proof`, `countersign-set`), each with the root it depends on, instead of one anchor backend that defaulted to a public chain. The offline table reads "yes, given the verifier's own root for the backend".
- Checkpoint: defined; `anchoredCheckpoint` carries it with its anchors.
- Hashes: base64url without padding; SHA-256 baseline, SHA-512 allowed; unknown algorithms reported as not checked. `recordHash` defined; `prev` is the previous `recordHash`, `null` in a witness's first record.
- Citation: `recordHash` and `location`, plus `receiptHash` at Level 2.
- Subject: absolute URI, normalized; a domain is its https origin; no equivalence claimed between forms.
- Witness key set names the operator; cosigners publish their own key sets; witness key rotation is an Observation of the key set signed by the old key, then a Rotation signed by the new key.
- `asOf`: grades in a separate `evaluation` block; the example answers only from records that existed at the time asked.
- Profiles: one JSON file per adopter, checked by a JSON Schema, with a neutral example; maximum observation age per class of decision.
- Open points: 1, 3, 6, 7, 8 and 9 updated; 10 added.
