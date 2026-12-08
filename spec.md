# Key Evidence Record v0: draft for review

Status: draft v0, 2026-12-07

A Key Evidence Record is the signed record that a witness issues about a key it observed at a source.

## Terms

| Term | Meaning |
| --- | --- |
| Witness | The party that observes keys at third-party sources, without their cooperation, and signs records about them. It is the Issuer in SCITT (Supply Chain Integrity, Transparency, and Trust) terms |
| Record | A SCITT Signed Statement that carries one fact |
| Fact | One typed piece of evidence: Observation, Rotation, Timestamp, Holder relation or Loss declaration |
| Evaluation profile | A policy chosen by the party that queries. It reads facts and returns grades, and it never writes to the log |
| Anchor backend | The external place where checkpoints are anchored, a public chain by default |
| Evidence store | The place where raw responses are kept, chosen by the client |

## Scope and boundary

A Key Evidence Record proves that an independent witness saw a key at a source at a given time. It does not prove that the key's holder authorized that key.

Three kinds of evidence are kept as separate facts and never merged into one trust grade:

- **Predecessor proof:** the previous key signed the transition to the next one. It is recorded as a Rotation fact with mode predecessor-signature.
- **Registry observation:** a registry or directory lists the new key for the identity. It is recorded as a Rotation fact with mode registry-endorsement.
- **Witness observation:** an independent witness saw the key at the source at a time. It is recorded as an Observation fact.

They can support each other. A witness receipt or a Timestamp never raises authorization; an outside receipt for the same record raises the time axis only. A query returns the facts and one grade per axis (authorization, time) as chosen by an evaluation profile, never a yes or no and never a combined score.

Out of scope: verdicts, authorization decisions and delegated authority. Those stay with the consumer.

## Envelope and receipt

Each record is a SCITT (Supply Chain Integrity, Transparency, and Trust) Signed Statement signed by the witness, as defined in RFC 9943, using COSE (CBOR Object Signing and Encryption). A Transparent Statement adds a COSE Receipt as defined in RFC 9942. Both are Proposed Standards published in June 2026.

| Element | In a Key Evidence Record | Defined by |
| --- | --- | --- |
| Signed Statement | `COSE_Sign1` signed by the witness | RFC 9943 |
| Issuer (`iss`) | Witness identifier, in the protected header CWT claims | RFC 9943 |
| Subject (`sub`) | Identifier of the identity whose key is observed (agent URI, domain or DID) | RFC 9943 |
| `kid` or `x5chain` | Witness statement-signing key | RFC 9943 |
| Payload | One fact as a JSON object canonicalized with JCS (RFC 8785); see the next section | This spec; RFC 9943 leaves the payload form to the implementation |
| Receipt | Level 2: `COSE_Sign1` from a transparency log with a Merkle inclusion proof (`RFC9162_SHA256`) | RFC 9942 |
| Transparent Statement | Level 2: the record with one or more receipts in its unprotected header | RFC 9943 |

SCITT covers the envelope and the receipt. The fact types and their fields are defined here and need a published media type.

A record can carry several receipts, one per transparency service. An outside party that logs the same record adds its receipt next to the witness's, and an evaluation profile can read that as independent time evidence. It does not change the authorization grade.

**Conformance levels.** Both levels use the same payload, so a record issued at Level 1 can be registered with a transparency service later without being reissued.

- **Level 1:** records hash-chained to each other (each one carries the hash of the previous in the `prev` field), with signed checkpoints, meaning chain heads, anchored at intervals on the anchor backend. A record is timestamped by the first anchored checkpoint that covers it. No transparency log is needed.
- **Level 2:** Level 1 plus a Merkle log and SCITT receipts from a transparency service, run by the witness or by a third party. Inclusion proofs become logarithmic instead of walking the chain.

## Facts and payload

Five fact types, with no order among them. Every payload carries `version` (0 until the spec is reviewed), `type`, `subject` (equal to the record's `sub`), `recordedAt` (the witness's clock) and `prev` (hash of the witness's previous record). Facts read from a source also carry `sourceUri` and `fetchedAt`. Readers ignore unknown fields.

| Fact | Fields | Rule |
| --- | --- | --- |
| Observation | `keyFingerprint` (algorithm and value, JWK thumbprint where applicable), `documentHash` (algorithm and digest), `status`: present, absent or unavailable with a reason. Optional: raw response, TLS evidence, directory response signature with created and expires, cache headers | Five fields reproduce an observation: subject, key fingerprint, source URI, document hash, capture time. The unit is the (source, key) pair, not the key alone |
| Rotation | `mode`: predecessor-signature, registry-endorsement, administrator-approval or observed-only; `predecessorKey`, `successorKey`, `proofHash`, `proofChecked`: yes, no or not attempted | The witness records which proof it saw and whether it checked it. That is the witness's word, so a verifier re-checks the proof itself against `proofHash`. observed-only means no proof |
| Timestamp | `timestampType`: timestamp authority, public chain, separate archive, other witness, qualified electronic time stamp (eIDAS) or none; `issuer`, `timestampedAt`, `timestampedHash`, `receiptHash` | A Timestamp never raises the authorization grade |
| Holder relation | `witnessIndependentOfHolder`, `holderCooperated` (the holder published the key) | Describes the observation, does not grade it |
| Loss declaration | `declarer`, `declaredAt`, `claimedEffectiveFrom`, `countersigner`, `evidenceHash`, `provenance`: observed or supplied | Never withdrawn. A correction is a new fact with `corrects` pointing at the earlier one |

The raw response and any proof artifact stay with the client, and the record carries their hashes. In watch mode, when nobody is asking, the response goes to the evidence store that the client named when it created the watch. The store is pluggable like the anchor backend, and the witness keeps only the hash and the signed record. An altered response is detectable against the logged hash; a lost one is not.

## Conflicts, and unavailable or changed sources

The log is append-only and never resolves a conflict. `asOf` returns the conflicting facts side by side and says that they conflict.

| Case | Recorded | `asOf` returns |
| --- | --- | --- |
| Two observations list different keys for the same source at overlapping times (two fetches, two vantage points or two witnesses) | Both Observation facts, each with its document hash and `fetchedAt` | Both pairs, flagged `conflict`. An evaluation profile may apply a rule such as most recent wins; that is a read-side choice and is never written to the log |
| Predecessor signature and registry listing name different successors | One Rotation fact per mode | Both Rotation facts under their own modes, with no merged grade |
| Source unavailable (timeout, 5xx, TLS failure) | Observation with `status` unavailable, a reason and no key fingerprint | A gap, not an absence. The interval widens and the answer lists the gap |
| Source returns different content at the same URI | A new Observation with a new `documentHash` | The interval boundary moves only if the key is missing from the new content. If the key is still listed it stays confirmed and the new hash is recorded |
| Directory lists the key no longer | Observation with `status` absent | First seen absent. Removal is not read as compromise |
| Source moves to a new URI | A new `watch` on the new (source, key) pair. The old pair stays in the log | Intervals per pair, so the old and the new source are visible side by side |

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

- **Key set:** the witness publishes its keys at a stable URI, each with a validity start. A record's `kid` selects the key.
- **Rotation:** a witness key rotation is a record signed by the old key that names the new key, countersigned by the new key and registered in the same log. It is a Rotation fact with mode predecessor-signature, like any other.
- **Separate keys:** record signing and log (receipt) signing use different keys.
- **External anchor:** each checkpoint, meaning a signed head of the log (a hash-chain head at Level 1, a Merkle tree head at Level 2), is anchored on the anchor backend, which sits outside the witness (a public chain by default). A checkpoint anchored before a time t shows that the records under it existed by t.
- **Witness key compromise:** the witness publishes a Loss declaration for its own key. Records anchored before the claimed compromise time keep their evidential value, because the anchor holds the checkpoint independently of the key. Records after it are unproven until re-observed by another witness.
- **Other witnesses:** a second independent witness logging the same (source, key) pair gives a Timestamp of type other witness, which an evaluation profile may weigh.

## Offline verification

With a bundle, a verifier checks that a named witness signed a record and that the log contains it, without calling the witness's API. The bundle holds the record (with its receipt at Level 2), the witness key set up to the record's time, the checkpoint that covers it (at Level 1 with the chain segment between them), and the raw response.

| Check | Offline | Needs |
| --- | --- | --- |
| Record signature against the witness key valid at that time | Yes | Key set in the bundle |
| Record is covered by a checkpoint: at Level 1 by walking the hash chain, at Level 2 by the receipt's Merkle inclusion proof | Yes | Chain segment and checkpoint (Level 1), or receipt and checkpoint (Level 2) |
| Checkpoint matches the external anchor | Partly | The hash comparison is offline. Confirming the anchor on the anchor backend needs a query to it, or a packaged proof (open) |
| `documentHash` equals the hash of the raw response | Yes | Raw response |
| `keyFingerprint` derives from the raw response | Yes | Raw response and the format adapter |
| Directory response signature, where the source signed it | Yes | Raw response, which carries the key and its created and expires times |
| Predecessor authorized the successor | Yes, in predecessor-signature mode | The signed transition held as proof. Without it the grade says so |
| The source served that content to the witness at that time | No | Trust in the witness, reduced by signed responses and by other witnesses |

The last row is what a witness receipt cannot prove offline. A record shows what the witness signed it saw, and independent witnesses are how that trust is reduced.

## asOf answer

`asOf` returns an interval per (source, key) pair, the facts behind it and one grade per axis from the chosen evaluation profile. The example is illustrative.

```json
{
  "subject": "agent-123",
  "asOf": "2026-03-01T00:00:00Z",
  "profile": "evidence-grades",
  "pairs": [{
    "sourceUri": "https://example.com/directory",
    "keyFingerprint": "sha256:Zk3...",
    "lastConfirmedBefore": "2026-02-27T09:14:00Z",
    "firstAbsentAfter": "2026-03-02T09:20:00Z",
    "observedSince": "2026-01-10T00:00:00Z",
    "gaps": [["2026-02-10T00:00:00Z", "2026-02-11T00:00:00Z"]],
    "authorization": { "mode": "predecessor-signature", "proofChecked": "yes" },
    "time": { "timestampType": "public-chain", "anchorBackend": "example-chain", "consensusTime": "2026-02-27T09:14:05Z" },
    "conflicts": [],
    "lossDeclaredLater": null,
    "receiptHashes": ["sha256:..."]
  }]
}
```

A consumer cites a record by its receipt hash. A verdict, a journal entry or a log can carry that hash and fetch the record later. The evaluation profile reads facts and never writes to the log.

## Open points

1. **Level 2 log.** A witness-run Merkle log (RFC 9162) that issues COSE receipts and anchors its tree head on the anchor backend, versus submitting records to a third-party SCITT transparency service. Level 1 does not depend on it. As far as we know, a public-chain consensus topic gives ordering and a running hash but not Merkle inclusion proofs. This is not yet verified for the anchor backend we would use.
2. **Payload media type and field names.** They are defined in this spec, in canonical JSON (RFC 8785), and need to be published after review, as an Internet-Draft or a repository spec.
3. **Anchor verification offline.** Whether a proof from the anchor backend can be packaged in the bundle so that confirming the anchor needs no query.
4. **What the log holds.** Hashes and anchors only, or full records. The client keeps the raw response. In watch mode the client names the evidence store when it creates the watch, and the store is pluggable like the anchor backend. What happens when no store is named is open.
5. **Client-supplied facts.** Whether the witness accepts Rotation proofs and Loss declarations the client already holds, marked `supplied`.
6. **Subject identifier across formats.** One scheme for agent URI, domain and DID, so that the same identity resolves to the same `sub`.
7. **Cadence and polling etiquette** for each source spec.
8. **Witness independence from the relying party.** The Holder relation fact records whether the witness is independent of the key's holder, not of the party that relies on the record. A witness operated by the audited party is no more independent than that party's own log. Whether to record who operates the witness, as a field or as part of its published key set, so that an evaluation profile can weigh it.
9. **Versioning.** This is version 0 and fields can change after review. Readers check `version` and ignore unknown fields.
