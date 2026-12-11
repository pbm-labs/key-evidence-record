# Key Evidence Record v0.1: draft for review

Status: draft v0.1, 2026-12-11. Supersedes [v0](https://github.com/pbm-labs/key-evidence-record/tree/v0); see [Changes from v0](#changes-from-v0).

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
| `kid` or `x5chain` | Witness statement-signing key | RFC 9943 |
| Payload | One fact as a JSON object canonicalized with JCS (RFC 8785); see [Facts and payload](#facts-and-payload) | This spec; RFC 9943 leaves the payload form to the implementation |
| Receipt | Level 2: `COSE_Sign1` from a transparency log with a Merkle inclusion proof (`RFC9162_SHA256`) | RFC 9942 |
| Transparent Statement | Level 2: the record with one or more receipts in its unprotected header | RFC 9943 |

SCITT covers the envelope and the receipt. The fact types and their fields are defined here and need a published media type.

A record can carry several receipts, one per transparency service. An outside party that logs the same record adds its receipt next to the witness's, and an evaluation profile can read that as independent time evidence. It does not change the authorization grade.

**Conformance levels.** Both levels use the same payload, so a record issued at Level 1 can be registered with a transparency service later without being reissued.

- **Level 1:** records hash-chained to each other (each one carries the hash of the previous in the `prev` field, as defined under [Hashes and identifiers](#hashes-and-identifiers)), with signed checkpoints, meaning chain heads, anchored at intervals. A record is timestamped by the first anchored checkpoint that covers it. No transparency log is needed.
- **Level 2:** Level 1 plus a Merkle log and SCITT receipts from a transparency service, run by the witness or by a third party. Inclusion proofs become logarithmic instead of walking the chain.

## Subject

`sub` is an absolute URI (RFC 3986): an agent URI, a DID, or an https URI. A domain name is written as the https URI of its origin with an empty path, for example `https://example.com`. Before it is signed it is normalized: scheme and host in lower case, default port removed, no fragment, percent-encoding normalized (RFC 3986 section 6.2.2). A DID is used as written by its method. The spec does not claim that two forms name the same identity. A binding between forms is something a witness can observe and record, and a profile says which form its consumers query.

## Hashes and identifiers

Every hash is written as an algorithm identifier, a colon and the digest encoded in base64url without padding (RFC 4648 section 5), for example `sha256:Zk3…`. The same encoding is used for JWK thumbprints (RFC 7638), so one rule covers every hash field. SHA-256 is the baseline: every witness emits it and every verifier supports it. SHA-512 is allowed wherever a hash is named. A verifier that meets an algorithm it does not support reports that check as not checked, never as valid. Log receipts stay SHA-256, as RFC 9162 defines them.

A record's hash (`recordHash`) is the SHA-256 of its `COSE_Sign1` encoded with an empty unprotected header, so that receipts added later at Level 2 do not change it. `prev` is the `recordHash` of the witness's previous record. In the first record of a witness's chain, and only there, `prev` is `null`.

`documentHash` is the hash of the response body as received from the source. `keyFingerprint` is the JWK thumbprint (RFC 7638, SHA-256) of the public key, computed from its JWK form whatever format the source uses, so the same key has the same fingerprint in a JWKS, a DID document or a certificate. `keyFingerprint` is always SHA-256, even where other hashes add SHA-512, so one key never has two fingerprints. For a key type with no registered JWK form, `keyFingerprint` is the SHA-256 of its SubjectPublicKeyInfo and the Observation sets `keyFingerprintKind` to `spki`; otherwise `keyFingerprintKind` is `jwk-thumbprint` or absent.

## Facts and payload

Five fact types, with no order among them. Every payload carries `version` (the string `"0.1"`), `type`, `subject` (equal to the record's `sub`), `recordedAt` (the witness's clock) and `prev` (hash of the witness's previous record). Facts read from a source also carry `sourceUri` and `fetchedAt`. Readers ignore unknown fields. A machine-readable form is in [`schema/ker-v0.1.schema.json`](schema/ker-v0.1.schema.json): its root validates fact payloads, and the other objects (checkpoint, anchored checkpoint, citation, watch declaration) are validated against `ker-v0.1.schema.json#/$defs/<name>`; field values are written in lower case with hyphens, for example `predecessor-signature`.

| Fact | Fields | Rule |
| --- | --- | --- |
| Observation | `keyFingerprint` (the key's fingerprint, see [Hashes and identifiers](#hashes-and-identifiers)), `documentHash` (algorithm and digest), `status`: present, absent or unavailable with a reason. Optional: `watchDeclarationHash`, `tlsEvidenceHash`, `directoryResponseSignature` (`created`, `expires`, `signatureHash`), `cacheHeaders`, `adapter` (name and version), `finalUri` and `httpStatus`, `tlsCertFingerprint`, `certificate` (see below) | Five fields reproduce an observation: subject, key fingerprint, source URI, document hash, capture time. The unit is the (source, key) pair, not the key alone |
| Rotation | `mode`: predecessor-signature, registry-endorsement, administrator-approval or observed-only; `predecessorKey`, `successorKey`, `proofHash`, `proofChecked`: yes, no or not attempted | The witness records which proof it saw and whether it checked it. That is the witness's word, so a verifier re-checks the proof itself against `proofHash`. observed-only means no proof |
| Timestamp | `timestampType`: timestamp authority, public chain, separate archive, checkpoint cosigner, qualified electronic time stamp (eIDAS) or none (schema values in lower case with hyphens, for example `qualified-electronic-time-stamp`); `issuer`, `timestampedAt`, `timestampedHash`, `receiptHash` | A Timestamp never raises the authorization grade |
| Holder relation | `witnessIndependentOfHolder`, `holderCooperated` (the holder took part in producing this evidence, for example by requesting the watch or supplying a proof, beyond publishing the key), `observationHash` (the `recordHash` of the Observation it describes) | Describes the observation, does not grade it |
| Loss declaration | `keyFingerprint` (the key declared lost), `declarer`, `declaredAt`, `claimedEffectiveFrom`, `countersigner`, `evidenceHash`, `provenance`: observed or supplied | Never withdrawn. A correction is a new fact with `corrects` pointing at the earlier one |

**Watch declaration.** Each watch publishes its declared check interval in advance, as a configuration document signed by the witness (a `COSE_Sign1` whose hash is computed like `recordHash`, with `version`, `sourceUri`, `subject`, `declaredInterval` as an ISO 8601 duration, `startedAt` and optional `endedAt`), kept outside the records and re-signed when it changes. Each Observation made under a watch carries `watchDeclarationHash`, the hash of the declaration in force, so every version that was relied on is tied to the log and anchored with it; a declaration re-signed later cannot change what earlier Observations point to. The client sees the interval before it relies on the watch, and the `asOf` answer then shows what was achieved, as the interval and the gaps, so the two can be compared.

**Unavailable sources.** An Observation with `status` unavailable carries no `keyFingerprint` and no `documentHash`. It carries `reason`, one of timeout, dns-failure, tls-failure, http-error, connection-refused or other, and may add `reasonDetail` as free text, so that different witnesses report the same failure the same way.

**Optional Observation fields.** `adapter` names the format adapter and its version, so a verifier can re-derive `keyFingerprint` with the same code. `finalUri` and `httpStatus` record where the request ended after redirects and what the source answered. `tlsCertFingerprint` is the SHA-256 of the leaf certificate the source presented on the connection. `tlsEvidenceHash` is the hash of fuller TLS evidence (the presented chain and handshake data) that the client keeps.

**Certificate observations.** When the observed key is carried in an X.509 certificate, `keyFingerprint` is still its JWK thumbprint, so the same key keeps the same fingerprint across certificates and formats. The `certificate` object adds `spkiHash` (SHA-256 of the SubjectPublicKeyInfo), `certFingerprint` (SHA-256 of the DER certificate), `notBefore`, `notAfter` and, where seen, `issuerCertFingerprint` and `chainHash` (hash of the presented chain).

The raw response, any TLS evidence and any proof artifact stay with the client, and the record carries their hashes. In watch mode, when nobody is asking, the response goes to the evidence store that the client named when it created the watch. The store is pluggable like the anchor backend, and the witness keeps only the hash and the signed record. An altered response is detectable against the logged hash; a lost one is not.

### Example

A neutral Observation payload, before JCS canonicalization. Values are illustrative.

```json
{
  "version": "0.1",
  "type": "observation",
  "subject": "https://agent.example.com",
  "recordedAt": "2026-03-01T09:14:02Z",
  "prev": "sha256:4f2a…",
  "sourceUri": "https://agent.example.com/.well-known/keys.json",
  "fetchedAt": "2026-03-01T09:14:00Z",
  "status": "present",
  "keyFingerprint": "sha256:Zk3…",
  "documentHash": "sha256:9b1c…",
  "adapter": { "name": "example-jwks", "version": "1.0.0" },
  "finalUri": "https://agent.example.com/.well-known/keys.json",
  "httpStatus": 200,
  "tlsCertFingerprint": "sha256:a07e…"
}
```

## Conflicts, and unavailable or changed sources

The log is append-only and never resolves a conflict. `asOf` returns the conflicting facts side by side and says that they conflict.

| Case | Recorded | `asOf` returns |
| --- | --- | --- |
| Two observations list different keys for the same source at overlapping times (two fetches, two vantage points or two witnesses) | Both Observation facts, each with its document hash and `fetchedAt` | Both pairs, flagged `conflict`. An evaluation profile may apply a rule such as most recent wins; that is a read-side choice and is never written to the log |
| Predecessor signature and registry listing name different successors | One Rotation fact per mode | Both Rotation facts under their own modes, with no merged grade |
| Source unavailable (timeout, 5xx, TLS failure) | Observation with `status` unavailable, a reason and no key fingerprint; it applies to every pair of that source | A gap, not an absence, for every pair of that source. The interval widens and the answer lists the gap |
| No observation where the watch declaration promised one | Nothing new; the watch declaration stands | A missed check, listed apart from gaps the source caused |
| Source returns different content at the same URI | A new Observation with a new `documentHash` | The interval boundary moves only if the key is missing from the new content. If the key is still listed it stays confirmed and the new hash is recorded |
| Directory lists the key no longer | Observation with `status` absent | First seen absent. Removal is not read as compromise |
| Source moves to a new URI | A new watch declaration for the new source, and new (source, key) pairs. The old pairs stay in the log | Intervals per pair, so the old and the new source are visible side by side |

The answer always states since when the pair has been observed, so that what was not seen shows up as such.

## Compromise, loss and revocation

A Loss declaration is a new fact with two times, one claimed and one observed. It never edits an earlier record.

- **Two times:** `claimedEffectiveFrom` is the declarer's claim and can be backdated. The time the witness saw the declaration, taken from `fetchedAt` and the log, cannot.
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

`anchors` is an array next to the checkpoint, not inside it, so types combine: anchoring the same checkpoint on two backends is two entries. The checkpoint is signed once; anchors come after it. Each entry has `type`, `issuer`, `anchoredAt`, `anchoredHash` (the `checkpointHash` it covers) and `proofHash`, all required, and may carry the proof itself.

A type defines how its proof is carried and which root it depends on. Strict offline anchor verification does not exist: every anchor verifies offline only given a root the verifier already trusts. The first types:

| Type | Carried | Root the verifier must already trust |
| --- | --- | --- |
| `tsa-token` | An RFC 3161 time-stamp token, or a qualified electronic time stamp (eIDAS), over the checkpoint hash | The time-stamp authority's certificate chain |
| `evm-receipt-proof` | The anchoring transaction, its Merkle proof against the block's receipts root, and the block header | The hash of the block that holds the anchoring transaction, or a header chain from that block to a block hash the verifier trusts, fetched from a source of the verifier's choosing |
| `countersign-set` | Signatures of M of N checkpoint cosigners over the checkpoint | The cosigners' published key sets |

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

`asOf` returns, per (source, key) pair, the interval and the facts behind it. The grades from the chosen evaluation profile come in a separate `evaluation` block, so the witness's facts can be read without them. The example is illustrative.

```json
{
  "subject": "https://agent.example.com",
  "asOf": "2026-03-01T00:00:00Z",
  "pairs": [{
    "sourceUri": "https://agent.example.com/.well-known/keys.json",
    "keyFingerprint": "sha256:Zk3…",
    "observedSince": "2026-01-10T00:00:00Z",
    "lastConfirmedBefore": "2026-02-28T18:14:00Z",
    "firstAbsentAfter": null,
    "declaredInterval": "PT6H",
    "gaps": [["2026-02-10T00:00:00Z", "2026-02-11T00:00:00Z"]],
    "missedChecks": [],
    "rotation": { "mode": "predecessor-signature", "proofChecked": "yes" },
    "anchors": [{ "type": "tsa-token", "anchoredAt": "2026-02-28T18:20:00Z" }],
    "conflicts": [],
    "lossDeclaredLater": null,
    "citations": [{ "recordHash": "sha256:…", "location": "https://evidence.example.com/records/…" }]
  }],
  "evaluation": {
    "profile": "example-audit",
    "decisionClass": "routine",
    "pairs": [{
      "keyFingerprint": "sha256:Zk3…",
      "authorization": "…",
      "time": "…",
      "observationAge": "PT5H46M",
      "maxAgeInForce": "PT24H"
    }]
  }
}
```

Anchors are summarized here; their full entries come with the checkpoint in the bundle. Every field in the answer reflects only records that existed at `asOf`. `firstAbsentAfter` is `null` here because no absent observation existed by then; a later one is not read back into the answer, and only a Loss declaration is reported after the fact, through `lossDeclaredLater`. The last confirmation at 18:14 with a six-hour interval puts the next check after `asOf`, so no check is missed.

A consumer cites a record with a citation: `recordHash` and `location`, plus `receiptHash` where a Level 2 receipt exists. The `recordHash` works at both levels. `location` is a URI for where the record is kept: the client's evidence store, a content-addressed URI, or a read-only endpoint of the witness. A verdict, a journal entry or a log carries the citation, and a verifier fetches the record later and checks it against the hash, so the store does not need to be trusted. The spec does not hold the evidence itself. The evaluation profile reads facts and never writes to the log.

## Profiles

Each adopter writes its own adopter profile, as a JSON file checked by [`schema/profile-v0.1.schema.json`](schema/profile-v0.1.schema.json); [`examples/profile-example.json`](examples/profile-example.json) is a neutral worked example, and the profile the `asOf` example evaluates against. One file can serve both roles: its adopter part says what records a use needs, and its evaluation part (minimums per axis, decision classes) says what a consumer accepts. A profile states which fact types it uses, which optional fields it requires, which source formats and format adapters it reads, which subject form its consumers query, which anchor types it accepts, the widest declared interval it accepts, and the minimum it accepts on each axis (for example: time must be anchored; authorization may be none, as long as the answer says so). A profile can set a maximum observation age per class of decision. The evaluation then records, for each pair, the age achieved (`observationAge`, from the last confirmation to the time asked) and the limit in force (`maxAgeInForce`). A watch with a declared interval can meet routine decisions, and a profile can require an observation at decision time where the stakes call for it. A profile narrows this spec; it never changes a field's meaning or adds a status value. The JSON Schema can be narrowed the same way, by an adopter schema that references it.

## Open points

1. **Level 2 log.** A witness-run Merkle log (RFC 9162) that issues COSE receipts and anchors its tree head, versus submitting records to a third-party SCITT transparency service. Level 1 does not depend on it. Some anchor backends give ordering and a running hash but not Merkle inclusion proofs.
2. **Payload media type and field names.** They are defined in this spec, in canonical JSON (RFC 8785), and need to be published after review, as an Internet-Draft or a repository spec.
3. **Anchor proof packaging.** Exact encodings for `evm-receipt-proof` and `countersign-set` in the bundle, and which further types to describe.
4. **What the log holds.** Hashes and anchors only, or full records. The client keeps the raw response. In watch mode the client names the evidence store when it creates the watch, and the store is pluggable like the anchor backend. What happens when no store is named is open.
5. **Client-supplied facts.** Whether the witness accepts Rotation proofs and Loss declarations the client already holds, marked `supplied`.
6. **Subject bindings across formats.** How a witness records an observed binding between two forms of the same identity (for example an agent URI and a DID).
7. **Cadence and polling etiquette** for each source spec. The watch declaration publishes the declared interval; what interval is polite for each source is open.
8. **Witness independence from the relying party.** The key set now names the witness operator, so an evaluation profile can weigh it. Whether to add a typed field for the relationship between the operator and the relying party is open.
9. **Versioning.** From v0.1 the core field names stay stable and change only with a version bump; readers ignore unknown fields. A record signed under an earlier version stays valid, because its hash covers the signed bytes, so a change costs readers support for more than one version and invalidates nothing. The media type is fixed after review: production citations should wait for v1, and a citation-only pilot can use v0.1 with the `version` field.
10. **Observed items other than keys.** Whether the record should cover items that carry no key, such as a DNS record that points to a key source. Decided only if an adopter asks for it; until then the scope stays key evidence.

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
