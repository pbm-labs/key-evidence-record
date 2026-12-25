#!/usr/bin/env python3
"""Reference verifier for Key Evidence Record v0.2 test bundles.

Checks a bundle offline: signatures, the hash chain, raw-response hashes,
anchors against the roots in the bundle, citations, the cases that must
fail, and the asOf answer recomputed from the records. A stored answer is
also checked for schema, profile hash, and that every citation names a
record in the bundle.

  python3 verifier/verify.py
  python3 verifier/verify.py examples/test-vectors
  python3 verifier/verify.py examples/auctaine-vectors

Requires cbor2, jsonschema, and cryptography. OpenSSL checks time-stamp tokens.
Test keys only. A pass means these bytes check out. It does not mean a real
witness saw a real key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import cbor2
import jsonschema
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

import asof
import evm
import rfc9162

REPO = Path(__file__).resolve().parents[1]
DEFAULT_BUNDLES = (
    REPO / "examples" / "test-vectors",
    REPO / "examples" / "auctaine-vectors",
    REPO / "examples" / "evm-vectors",
)
DURATION = re.compile(
    r"^PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?$"
)


class Report:
    def __init__(self):
        self.passed = 0
        self.failed = []
        self.unchecked = []

    def ok(self, condition, message):
        if condition:
            self.passed += 1
        else:
            self.failed.append(message)

    def skip(self, message):
        self.unchecked.append(message)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text):
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def sha256_hash(data):
    return "sha256:" + b64(hashlib.sha256(data).digest())


def jcs(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda item: item.encode("utf-16-be"))
        return "{" + ",".join(jcs(key) + ":" + jcs(value[key]) for key in keys) + "}"
    raise TypeError(type(value))


def duration_seconds(text):
    match = DURATION.match(text or "")
    if not match or text == "PT":
        return None
    hours, minutes, seconds = match.groups()
    return int(hours or 0) * 3600 + int(minutes or 0) * 60 + int(seconds or 0)


def load_json(path):
    return json.loads(path.read_text())


def cose_parts(raw):
    tag = cbor2.loads(raw)
    if not isinstance(tag, cbor2.CBORTag) or tag.tag != 18:
        raise ValueError("not a COSE_Sign1 tag 18")
    if not isinstance(tag.value, list) or len(tag.value) != 4:
        raise ValueError("COSE_Sign1 is not a four-item array")
    protected, unprotected, payload, signature = tag.value
    return tag, protected, unprotected, payload, signature


def canonical_ok(raw):
    tag = cbor2.loads(raw)
    return cbor2.dumps(tag, canonical=True) == raw


def verify_signature(raw, keys):
    tag, protected, unprotected, payload, signature = cose_parts(raw)
    header = cbor2.loads(protected)
    kid = header.get(4)
    if isinstance(kid, bytes):
        kid = kid.decode()
    if kid not in keys:
        raise ValueError("unknown kid " + str(kid))
    signed = cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)
    ed25519.Ed25519PublicKey.from_public_bytes(keys[kid]).verify(signature, signed)
    return kid, unprotected, payload


def thumbprint(jwk):
    if jwk.get("kty") == "OKP":
        members = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}
    elif jwk.get("kty") == "EC":
        members = {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}
    elif jwk.get("kty") == "RSA":
        members = {"e": jwk["e"], "kty": jwk["kty"], "n": jwk["n"]}
    elif jwk.get("kty") == "AKP" and jwk.get("alg") and jwk.get("pub"):
        # RFC 9964 section 6: AKP thumbprints include alg, kty and pub.
        members = {"alg": jwk["alg"], "kty": jwk["kty"], "pub": jwk["pub"]}
    else:
        return None
    return sha256_hash(jcs(members).encode())


def jwks_thumbprints(raw_bytes):
    try:
        doc = json.loads(raw_bytes)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("keys"), list):
        return None
    prints = []
    for key in doc["keys"]:
        if isinstance(key, dict):
            value = thumbprint(key)
            if value:
                prints.append(value)
    return prints


def did_thumbprints(raw_bytes):
    try:
        doc = json.loads(raw_bytes)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(doc, dict) or not str(doc.get("id") or "").startswith("did:"):
        return None
    prints = []
    for field in ("verificationMethod", "assertionMethod", "authentication"):
        for item in doc.get(field) or []:
            if not isinstance(item, dict):
                continue
            key = item.get("publicKeyJwk")
            if isinstance(key, dict):
                value = thumbprint(key)
                if value and value not in prints:
                    prints.append(value)
    return prints


def document_thumbprints(raw_bytes):
    prints = jwks_thumbprints(raw_bytes)
    if prints is not None:
        return prints
    return did_thumbprints(raw_bytes)


def record_hash_of(raw):
    """SHA-256 of the record with its unprotected header replaced by the empty map."""
    tag, protected, unprotected, payload, signature = cose_parts(raw)
    if unprotected == {}:
        return sha256_hash(raw)
    rebuilt = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)
    return sha256_hash(rebuilt)


class Bundle:
    def __init__(self, root):
        self.root = root.resolve()
        self.manifest = load_json(self.root / "bundle.json")
        self.report = Report()

    def path(self, relative):
        return (self.root / relative).resolve()

    def read(self, relative):
        return self.path(relative).read_bytes()


def key_map(bundle):
    keys = {}
    witness = load_json(bundle.path(bundle.manifest["witnessKeySet"]))
    for entry in witness["keys"]:
        keys[entry["kid"]] = b64d(entry["x"])
    cosigner_path = bundle.root / "trust" / "cosigners.json"
    threshold = 1
    if cosigner_path.exists():
        cosigners = load_json(cosigner_path)
        threshold = int(cosigners.get("threshold") or 1)
        for entry in cosigners["cosigners"]:
            keys[entry["kid"]] = b64d(entry["x"])
    agent_path = bundle.root / "agent-keys.json"
    if agent_path.exists():
        for entry in load_json(agent_path)["keys"]:
            keys[entry["kid"]] = b64d(entry["x"])
    idp_path = bundle.root / "idp-key.json"
    if idp_path.exists():
        entry = load_json(idp_path)
        if "kid" in entry and "x" in entry:
            keys[entry["kid"]] = b64d(entry["x"])
        elif "jwk" in entry and "kid" in entry["jwk"] and "x" in entry["jwk"]:
            keys[entry["jwk"]["kid"]] = b64d(entry["jwk"]["x"])
        elif "keys" in entry:
            for item in entry["keys"]:
                keys[item["kid"]] = b64d(item["x"])
    return keys, threshold, witness


def check_manifest(bundle):
    report = bundle.report
    for item in bundle.manifest["files"]:
        path = bundle.path(item["path"])
        report.ok(path.is_file(), item["path"] + " is listed and missing")
        if path.is_file():
            report.ok(sha256_hash(path.read_bytes()) == item["sha256"], item["path"] + " hash")


def check_watch(bundle, keys, schema):
    report = bundle.report
    watches = {}
    watch_dir = bundle.root / "watch"
    if not watch_dir.is_dir():
        report.skip("no watch directory")
        return watches
    validator = jsonschema.Draft202012Validator(
        {"$defs": schema["$defs"], "$ref": "#/$defs/watchDeclaration"}
    )
    for path in sorted(watch_dir.glob("*.cose")):
        raw = path.read_bytes()
        label = "watch " + path.name
        try:
            report.ok(canonical_ok(raw), label + " canonical encoding")
            kid, unprotected, payload = verify_signature(raw, keys)
            report.ok(unprotected == {}, label + " empty unprotected header")
            declaration = json.loads(payload)
            validator.validate(declaration)
            report.ok(True, label + " schema")
        except Exception as exc:
            report.ok(False, label + " failed: " + str(exc))
            continue
        interval = duration_seconds(declaration["declaredInterval"])
        report.ok(interval is not None and interval > 0, label + " interval")
        if "tolerance" in declaration:
            tolerance = duration_seconds(declaration["tolerance"])
            report.ok(
                tolerance is not None and interval is not None and tolerance < interval,
                label + " tolerance shorter than interval",
            )
        elif interval is not None and interval < 10:
            report.ok(False, label + " interval under ten seconds needs an explicit tolerance")
        watches[sha256_hash(raw)] = declaration
        readable = path.with_suffix(".payload.json")
        if readable.exists():
            report.ok(load_json(readable) == declaration, label + " readable copy")
    return watches


def raw_index(bundle):
    raw_dir = bundle.root / "raw"
    by_hash = {}
    if raw_dir.is_dir():
        for path in raw_dir.iterdir():
            if path.is_file():
                by_hash[sha256_hash(path.read_bytes())] = path
    return by_hash


def check_records(bundle, keys, schema, watches, raws):
    report = bundle.report
    records = []
    validator = jsonschema.Draft202012Validator(schema)
    prev = None
    paths = sorted((bundle.root / "records").glob("*.cose"))
    report.ok(len(paths) > 0, "bundle has records")
    for path in paths:
        raw = path.read_bytes()
        label = path.name
        try:
            report.ok(raw[:2] == b"\xd2\x84", label + " starts as tag 18")
            report.ok(canonical_ok(raw), label + " canonical encoding")
            kid, unprotected, payload_bytes = verify_signature(raw, keys)
            report.ok(unprotected == {}, label + " empty unprotected header")
            payload = json.loads(payload_bytes)
            validator.validate(payload)
            report.ok(True, label + " schema")
        except Exception as exc:
            detail = str(exc) or exc.__class__.__name__
            report.ok(False, label + " failed: " + detail)
            continue
        digest = record_hash_of(raw)
        report.ok(digest == sha256_hash(raw), label + " level 1 hash is the file hash")
        report.ok(payload.get("prev") == prev, label + " chain")
        prev = digest
        readable = path.with_suffix(".payload.json")
        if readable.exists():
            report.ok(load_json(readable) == payload, label + " readable copy")
        if payload.get("type") == "observation":
            check_observation(report, label, payload, watches, raws)
        elif payload.get("type") == "rotation":
            check_rotation(report, label, payload, keys, raws)
        elif payload.get("type") == "loss-declaration" and "evidenceHash" in payload:
            report.ok(payload["evidenceHash"] in raws, label + " evidence hash matches a raw file")
        elif payload.get("type") == "timestamp":
            report.ok(
                any(item["hash"] == payload.get("timestampedHash") for item in records),
                label + " timestamps a record already in the chain",
            )
        records.append({"path": path, "hash": digest, "payload": payload, "raw": raw})
    return records


def check_observation(report, label, payload, watches, raws):
    watch_hash = payload.get("watchDeclarationHash")
    if watch_hash:
        report.ok(watch_hash in watches, label + " watch declaration hash")
        if watch_hash in watches:
            report.ok(
                watches[watch_hash]["sourceUri"] == payload.get("sourceUri"),
                label + " watch source matches the observation",
            )
    if payload.get("status") == "unavailable":
        report.ok("keyFingerprint" not in payload, label + " unavailable has no fingerprint")
        report.ok("documentHash" not in payload, label + " unavailable has no document hash")
        return
    document_hash = payload.get("documentHash")
    report.ok(document_hash in raws, label + " document hash matches a raw response")
    if document_hash not in raws:
        return
    prints = document_thumbprints(raws[document_hash].read_bytes())
    fingerprint = payload.get("keyFingerprint")
    if prints is None:
        report.skip(label + " raw response is not a key document, fingerprint not re-derived")
    elif payload.get("status") == "present":
        report.ok(fingerprint in prints, label + " fingerprint is in the key set")
    elif payload.get("status") == "absent":
        report.ok(fingerprint not in prints, label + " fingerprint is absent from the key set")
    tls = payload.get("tlsCertFingerprint")
    if tls:
        report.ok(tls in raws, label + " TLS fingerprint matches a raw leaf")


def check_rotation(report, label, payload, keys, raws):
    proof_hash = payload.get("proofHash")
    report.ok(proof_hash in raws, label + " proof hash matches a raw file")
    if proof_hash not in raws:
        return
    proof = raws[proof_hash]
    if payload.get("mode") == "predecessor-signature":
        try:
            raw = proof.read_bytes()
            report.ok(canonical_ok(raw), label + " proof canonical encoding")
            kid, unprotected, body = verify_signature(raw, keys)
            report.ok(unprotected == {}, label + " proof empty unprotected header")
            statement = json.loads(body)
            report.ok(statement.get("predecessor") == payload.get("predecessorKey"), label + " proof predecessor")
            report.ok(statement.get("successor") == payload.get("successorKey"), label + " proof successor")
            report.ok(payload.get("proofChecked") == "yes", label + " proofChecked")
        except Exception as exc:
            report.ok(False, label + " predecessor proof failed: " + str(exc))
    elif payload.get("mode") == "registry-endorsement":
        try:
            listing = json.loads(proof.read_bytes())
        except (ValueError, UnicodeDecodeError):
            report.skip(label + " registry listing is not JSON")
            return
        report.ok(listing.get("previousKey") == payload.get("predecessorKey"), label + " listing previous key")
        report.ok(listing.get("currentKey") == payload.get("successorKey"), label + " listing current key")
    else:
        report.skip(label + " proof mode " + str(payload.get("mode")) + " not re-checked")


def checkpoint_files(bundle):
    listed = bundle.manifest.get("checkpoints") or []
    found = []
    for name in listed:
        found.append(bundle.path(name))
    if not found:
        found = sorted(bundle.root.glob("anchored-checkpoint*.json"))
    return found


def openssl_ts(bundle, token_path, target_bytes):
    digest = hashlib.sha256(target_bytes).hexdigest()
    command = [
        "openssl", "ts", "-verify", "-digest", digest,
        "-in", str(token_path),
        "-CAfile", str(bundle.root / "trust" / "tsa-root.pem"),
    ]
    untrusted = bundle.root / "trust" / "tsa.pem"
    if untrusted.exists():
        command.extend(["-untrusted", str(untrusted)])
    result = subprocess.run(command, capture_output=True, text=True)
    return result.returncode == 0 and "Verification: OK" in result.stdout


def check_checkpoints(bundle, keys, schema, records, threshold):
    report = bundle.report
    by_hash = {item["hash"]: item for item in records}
    validator = jsonschema.Draft202012Validator(
        {"$defs": schema["$defs"], "$ref": "#/$defs/anchoredCheckpoint"}
    )
    anchors_dir = bundle.root / "anchors"
    proof_files = {}
    if anchors_dir.is_dir():
        for path in anchors_dir.iterdir():
            if path.is_file():
                proof_files[sha256_hash(path.read_bytes())] = path
    for path in checkpoint_files(bundle):
        anchored = load_json(path)
        label = path.name
        try:
            validator.validate(anchored)
            report.ok(True, label + " schema")
        except Exception as exc:
            report.ok(False, label + " schema failed: " + str(exc))
            continue
        raw = b64d(anchored["checkpointCose"])
        report.ok(sha256_hash(raw) == anchored["checkpointHash"], label + " checkpoint hash")
        cose_path = None
        for candidate in bundle.root.glob("checkpoint*.cose"):
            if candidate.read_bytes() == raw:
                cose_path = candidate
                break
        report.ok(cose_path is not None, label + " checkpoint bytes match a .cose file")
        try:
            report.ok(canonical_ok(raw), label + " canonical encoding")
            kid, unprotected, payload_bytes = verify_signature(raw, keys)
            report.ok(unprotected == {}, label + " empty unprotected header")
            payload = json.loads(payload_bytes)
            jsonschema.Draft202012Validator(
                {"$defs": schema["$defs"], "$ref": "#/$defs/checkpoint"}
            ).validate(payload)
            report.ok(payload == anchored["checkpoint"], label + " decoded checkpoint")
        except Exception as exc:
            report.ok(False, label + " signature failed: " + str(exc))
            continue
        size = payload["size"]
        report.ok(1 <= size <= len(records), label + " size within the chain")
        if 1 <= size <= len(records):
            report.ok(records[size - 1]["hash"] == payload["head"], label + " head is the record at that size")
        for anchor in anchored["anchors"]:
            check_anchor(bundle, report, label, anchor, anchored["checkpointHash"], keys, threshold, proof_files, raw)
    # A timestamp fact may carry its own receipt, separate from the checkpoint anchors.
    for item in records:
        payload = item["payload"]
        if payload.get("type") != "timestamp":
            continue
        receipt = payload.get("receiptHash")
        target = by_hash.get(payload.get("timestampedHash"))
        if receipt in proof_files and target and proof_files[receipt].suffix == ".tsr":
            report.ok(
                openssl_ts(bundle, proof_files[receipt], target["raw"]),
                item["path"].name + " time-stamp token",
            )
        elif receipt:
            report.skip(item["path"].name + " receipt is not a time-stamp token in anchors/")


def check_anchor(bundle, report, label, anchor, checkpoint_hash, keys, threshold, proof_files, checkpoint_raw):
    kind = anchor["type"]
    report.ok(anchor.get("anchoredHash") == checkpoint_hash, label + " " + kind + " covers the checkpoint")
    proof_hash = anchor.get("proofHash")
    proof_path = proof_files.get(proof_hash)
    if anchor.get("proof"):
        proof_bytes = b64d(anchor["proof"])
        report.ok(sha256_hash(proof_bytes) == proof_hash, label + " " + kind + " embedded proof hash")
    else:
        proof_bytes = None
    if proof_path is None and proof_bytes is None:
        report.skip(label + " " + kind + " proof bytes are not in the bundle")
        return
    if proof_path is not None:
        report.ok(sha256_hash(proof_path.read_bytes()) == proof_hash, label + " " + kind + " proof file hash")
        if proof_bytes is None:
            proof_bytes = proof_path.read_bytes()
    if kind == "countersign-set":
        try:
            items = cbor2.loads(proof_bytes)
            report.ok(isinstance(items, list) and len(items) >= threshold, label + " countersign threshold")
            seen = []
            for item in items:
                kid, unprotected, payload = verify_signature(item, keys)
                report.ok(unprotected == {}, label + " countersign empty unprotected header")
                report.ok(payload == checkpoint_hash.encode(), label + " countersign covers checkpoint hash")
                seen.append(kid)
            report.ok(len(seen) == len(set(seen)), label + " countersign kids are distinct")
        except (InvalidSignature, Exception) as exc:
            report.ok(False, label + " countersign failed: " + str(exc))
    elif kind == "tsa-token":
        token = proof_path
        if token is None:
            handle = tempfile.NamedTemporaryFile(suffix=".tsr", delete=False)
            handle.write(proof_bytes)
            handle.close()
            token = Path(handle.name)
        report.ok(openssl_ts(bundle, token, checkpoint_raw), label + " time-stamp token")
    elif kind == "evm-receipt-proof":
        check_evm_proof(bundle, report, label, proof_bytes, checkpoint_hash)
    else:
        report.skip(label + " anchor type " + kind + " not checked")


def check_evm_proof(bundle, report, label, proof_bytes, checkpoint_hash):
    """Check the packaged proof against a trusted block hash."""
    try:
        proof = cbor2.loads(proof_bytes)
    except Exception as exc:
        report.ok(False, label + " evm proof is not CBOR: " + str(exc))
        return
    report.ok(isinstance(proof, dict), label + " evm proof is a map")
    if not isinstance(proof, dict):
        return
    report.ok(cbor2.dumps(proof, canonical=True) == proof_bytes, label + " evm proof canonical encoding")
    required = {
        1: "chain id",
        2: "block hash",
        3: "block header",
        4: "transaction",
        5: "receipt",
        6: "receipt proof",
        7: "receipts root",
    }
    for key, name in required.items():
        report.ok(key in proof, label + " evm proof has " + name)
    block_hash = proof.get(2)
    report.ok(isinstance(block_hash, (bytes, bytearray)) and len(block_hash) == 32, label + " evm block hash is 32 bytes")
    report.ok(isinstance(proof.get(6), list) and proof.get(6), label + " evm receipt proof is a non-empty list")
    trusted_hashes = []
    multi = bundle.root / "trust" / "evm-block-hashes"
    single = bundle.root / "trust" / "evm-block-hash"
    lines = []
    if multi.exists():
        lines.extend(multi.read_text().splitlines())
    elif single.exists():
        lines.append(single.read_text())
    if not lines:
        report.skip(label + " evm-receipt-proof needs a trusted block hash")
        return
    for line in lines:
        expected = line.strip().encode() if isinstance(line, str) else line.strip()
        if not expected:
            continue
        if expected.startswith(b"0x"):
            trusted_hashes.append(bytes.fromhex(expected[2:].decode()))
        elif len(expected) == 64:
            trusted_hashes.append(bytes.fromhex(expected.decode()))
    report.ok(block_hash in trusted_hashes, label + " evm block hash matches a trusted hash")
    try:
        header = proof[3]
        report.ok(evm.keccak256(header) == bytes(block_hash), label + " evm block hash is the header hash")
        receipts_root = evm.header_receipts_root(header)
        report.ok(receipts_root == bytes(proof[7]), label + " evm receipts root matches the header")
        receipt = proof[5]
        included = False
        for index in range(0, 256):
            key = evm.rlp_encode(index)
            if evm.verify_proof(receipts_root, key, receipt, proof[6]):
                included = True
                break
        report.ok(included, label + " evm receipt is included under the receipts root")
        tx, data = evm.decode_signed_transaction(proof[4])
        report.ok(isinstance(tx, list) and tx, label + " evm transaction is an RLP list")
        report.ok(isinstance(data, (bytes, bytearray)) and checkpoint_hash.encode() in data, label + " evm transaction carries the checkpoint hash")
    except Exception as exc:
        report.ok(False, label + " evm inclusion failed: " + (str(exc) or exc.__class__.__name__))


def check_unanchored_checkpoints(bundle, keys, schema, records):
    """Verify a signed checkpoint that has no anchor file next to it."""
    report = bundle.report
    anchored_bytes = set()
    for path in checkpoint_files(bundle):
        if path.is_file():
            anchored_bytes.add(b64d(load_json(path)["checkpointCose"]))
    validator = jsonschema.Draft202012Validator(
        {"$defs": schema["$defs"], "$ref": "#/$defs/checkpoint"}
    )
    for path in sorted(bundle.root.glob("checkpoint*.cose")):
        raw = path.read_bytes()
        if raw in anchored_bytes:
            continue
        label = path.name
        try:
            report.ok(canonical_ok(raw), label + " canonical encoding")
            kid, unprotected, payload_bytes = verify_signature(raw, keys)
            report.ok(unprotected == {}, label + " empty unprotected header")
            payload = json.loads(payload_bytes)
            validator.validate(payload)
            report.ok(True, label + " schema")
        except Exception as exc:
            report.ok(False, label + " failed: " + str(exc))
            continue
        size = payload["size"]
        report.ok(1 <= size <= len(records), label + " size within the chain")
        if 1 <= size <= len(records):
            report.ok(records[size - 1]["hash"] == payload["head"], label + " head is the record at that size")
        report.skip(label + " has no anchor")


def locations_for(bundle, records):
    """Map a citation location to a record hash, using the trailing record number."""
    by_number = {}
    for item in records:
        by_number[item["path"].name.split("-", 1)[0]] = item["hash"]
    return by_number


def check_citation(report, label, citation, by_number, by_hash):
    digest = citation.get("recordHash")
    report.ok(digest in by_hash, label + " names a record in the bundle")
    location = citation.get("location") or ""
    number = location.rstrip("/").split("/")[-1]
    if number in by_number:
        report.ok(by_number[number] == digest, label + " location matches that record")


def location_prefix(bundle):
    note = bundle.manifest.get("_note") or ""
    match = re.search(r"(https?://[^\s]+/records/)", note)
    if match:
        return match.group(1)
    return "https://evidence.example.com/records/"


def checkpoint_summaries(bundle):
    found = []
    for path in checkpoint_files(bundle):
        if not path.is_file():
            continue
        data = load_json(path)
        found.append({
            "size": data["checkpoint"]["size"],
            "anchors": data.get("anchors") or [],
        })
    return found


def check_answers(bundle, schema, profile, records, watches):
    report = bundle.report
    by_hash = {item["hash"]: item for item in records}
    by_number = locations_for(bundle, records)
    profile_hash = sha256_hash(jcs(profile).encode()) if profile is not None else None
    prefix = location_prefix(bundle)
    checkpoints = checkpoint_summaries(bundle)
    answer_validator = jsonschema.Draft202012Validator(
        {"$defs": schema["$defs"], "$ref": "#/$defs/asOfAnswer"}
    )
    for path in sorted(bundle.root.glob("asof-*.json")) + (
        [bundle.root / "asof-answer.json"] if (bundle.root / "asof-answer.json").exists() else []
    ):
        answer = load_json(path)
        label = path.name
        try:
            answer_validator.validate(answer)
            report.ok(True, label + " schema")
        except Exception as exc:
            report.ok(False, label + " schema failed: " + str(exc))
            continue
        evaluation = answer.get("evaluation") or {}
        if evaluation:
            report.ok(profile is not None, label + " names a profile the bundle does not carry")
            if profile is not None:
                report.ok(evaluation.get("profileHash") == profile_hash, label + " profile hash")
                report.ok(evaluation.get("profile") == profile.get("name"), label + " profile name")
        for pair in answer.get("pairs") or []:
            for field in ("citations", "rotations", "conflicts", "lossDeclarations", "lossDeclaredLater"):
                for citation in pair.get(field) or []:
                    check_citation(report, label + " " + field, citation, by_number, by_hash)
        for pair in evaluation.get("pairs") or []:
            cited = pair.get("observationAtDecisionRecord")
            if cited:
                check_citation(report, label + " decision observation", cited, by_number, by_hash)
        decision_class = evaluation.get("decisionClass") if evaluation else None
        recomputed = asof.recompute(
            records, watches, checkpoints, profile if evaluation else None,
            answer["asOf"], decision_class, prefix, answer["subject"], profile_hash,
        )
        diffs = asof.differences(answer, recomputed)
        report.ok(not diffs, label + " matches the answer recomputed from the records")
        for diff in diffs[:8]:
            report.ok(False, label + " " + diff)
    for path in sorted(bundle.root.glob("decision-*.json")) + (
        [bundle.root / "decision-record.json"] if (bundle.root / "decision-record.json").exists() else []
    ):
        decision = load_json(path)
        label = path.name
        evidence = decision.get("evidence") or {}
        citation = evidence.get("citation")
        report.ok(isinstance(citation, dict), label + " has a citation")
        if isinstance(citation, dict):
            check_citation(report, label, citation, by_number, by_hash)
        if evidence.get("profileHash") and profile_hash:
            report.ok(evidence["profileHash"] == profile_hash, label + " profile hash")


def check_profile(bundle, profile_schema):
    report = bundle.report
    relative = bundle.manifest.get("profile")
    if not relative:
        report.skip("bundle names no profile")
        return None
    path = bundle.path(relative)
    profile = load_json(path)
    try:
        jsonschema.Draft202012Validator(profile_schema).validate(profile)
        report.ok(True, "profile schema")
    except Exception as exc:
        report.ok(False, "profile schema failed: " + str(exc))
        return profile
    names = [item["name"] for item in profile.get("decisionClasses") or []]
    report.ok(len(names) == len(set(names)) and all(names), "profile class names are unique")
    return profile


def check_profile_observations(bundle, profile, records, watches):
    report = bundle.report
    required = profile.get("requiredObservationFields") or []
    widest = duration_seconds(profile.get("maxDeclaredInterval"))
    for declaration in watches.values():
        interval = duration_seconds(declaration.get("declaredInterval"))
        if widest is not None and interval is not None:
            report.ok(interval <= widest, "watch interval is within the profile maximum")
    adapters = []
    for item in profile.get("sourceFormats") or []:
        adapters.extend(item.get("adapters") or [])
    for item in records:
        payload = item["payload"]
        if payload.get("type") != "observation":
            continue
        label = item["path"].name
        status = payload.get("status")
        for field in required:
            if field == "watchDeclarationHash" or status in ("present", "absent"):
                report.ok(field in payload, label + " has profile field " + field)
        adapter = (payload.get("adapter") or {}).get("name")
        if adapters and status in ("present", "absent"):
            report.ok(adapter in adapters, label + " adapter is one the profile names")


def expect_fail(report, label, condition_failed):
    report.ok(condition_failed, label)


def check_negative(bundle, keys, schema, profile_schema):
    report = bundle.report
    negative = bundle.root / "negative"
    if not negative.is_dir():
        return
    tampered = negative / "records" / "tampered-at-decision.cose"
    if tampered.exists():
        raw = tampered.read_bytes()
        failed = False
        try:
            verify_signature(raw, keys)
        except Exception:
            failed = True
        expect_fail(report, "tampered record is rejected", failed)
    short_tag = negative / "records" / "non-shortest-tag.cose"
    if short_tag.exists():
        raw = short_tag.read_bytes()
        expect_fail(report, "non-shortest tag is rejected", raw[:2] != b"\xd2\x84" or not canonical_ok(raw))
    short_watch = negative / "watch" / "short-interval-no-tolerance.cose"
    if short_watch.exists():
        raw = short_watch.read_bytes()
        rejected = False
        try:
            kid, unprotected, payload = verify_signature(raw, keys)
            declaration = json.loads(payload)
            interval = duration_seconds(declaration.get("declaredInterval"))
            rejected = "tolerance" not in declaration and interval is not None and interval < 10
        except Exception:
            rejected = True
        expect_fail(report, "short watch without tolerance is rejected", rejected)
    bad_payload = negative / "payloads" / "unavailable-with-fingerprint.json"
    if bad_payload.exists():
        failed = False
        try:
            jsonschema.Draft202012Validator(schema).validate(load_json(bad_payload))
        except jsonschema.ValidationError:
            failed = True
        expect_fail(report, "unavailable observation with a fingerprint is rejected", failed)
    for name, label in (
        ("unknown-field.json", "profile with an unknown field is rejected"),
        ("window-with-false-flag.json", "decision window without the requirement is rejected"),
        ("schema-inside-class.json", "schema keyword inside a class is rejected"),
    ):
        path = negative / "profiles" / name
        if path.exists():
            failed = False
            try:
                jsonschema.Draft202012Validator(profile_schema).validate(load_json(path))
            except jsonschema.ValidationError:
                failed = True
            expect_fail(report, label, failed)
    duplicate = negative / "profiles" / "duplicate-class-name.json"
    if duplicate.exists():
        profile = load_json(duplicate)
        names = [item["name"] for item in profile.get("decisionClasses") or []]
        expect_fail(report, "duplicate class name is rejected", len(names) != len(set(names)))


def verify_detached(raw, keys, payload):
    tag, protected, unprotected, stored, signature = cose_parts(raw)
    if stored is not None:
        raise ValueError("receipt payload is not detached")
    header = cbor2.loads(protected)
    kid = header.get(4)
    if isinstance(kid, bytes):
        kid = kid.decode()
    if kid not in keys:
        raise ValueError("unknown kid " + str(kid))
    signed = cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)
    ed25519.Ed25519PublicKey.from_public_bytes(keys[kid]).verify(signature, signed)
    return kid, header, unprotected


def check_level2(bundle, records, keys):
    report = bundle.report
    folder = bundle.root / "level2"
    if not folder.is_dir() or not records:
        return
    paths = sorted(folder.glob("*-with-receipt.cose"))
    if not paths:
        return
    by_number = {item["path"].name.split("-", 1)[0]: item for item in records}
    entries = [item["raw"] for item in records]
    checkpoint_path = folder / "checkpoint.cose"
    expected_root = None
    if checkpoint_path.exists():
        try:
            checkpoint_raw = checkpoint_path.read_bytes()
            kid, _, payload = verify_signature(checkpoint_raw, keys)
            checkpoint = json.loads(payload)
            expected_root = checkpoint["head"]
            report.ok(checkpoint.get("size") == len(records), "level 2 checkpoint size")
            report.ok(kid in keys, "level 2 checkpoint key")
        except Exception as exc:
            report.ok(False, "level 2 checkpoint failed: " + (str(exc) or exc.__class__.__name__))
            return
    for path in paths:
        number = path.name.split("-", 1)[0]
        item = by_number.get(number)
        label = path.name
        if item is None:
            report.ok(False, label + " names a record that is not in the chain")
            continue
        raw = path.read_bytes()
        try:
            digest = record_hash_of(raw)
            report.ok(digest == item["hash"], label + " keeps the level 1 hash")
            report.ok(digest != sha256_hash(raw), label + " bytes differ from the level 1 record")
            report.ok(canonical_ok(raw), label + " canonical encoding")
            _, _, unprotected, _, _ = cose_parts(raw)
            receipts = unprotected.get(394) or []
            report.ok(isinstance(receipts, list) and receipts, label + " carries a receipt")
            expected_index = int(number) - 1
            for receipt in receipts:
                report.ok(isinstance(receipt, (bytes, bytearray)), label + " receipt is a byte string")
                report.ok(canonical_ok(receipt), label + " receipt canonical encoding")
                _, protected, receipt_unprotected, stored, _ = cose_parts(receipt)
                report.ok(stored is None, label + " receipt payload is detached")
                header = cbor2.loads(protected)
                report.ok(header.get(395) == 1, label + " receipt vds is RFC9162_SHA256")
                proofs = ((receipt_unprotected.get(396) or {}).get(-1)) or []
                report.ok(isinstance(proofs, list) and proofs, label + " receipt has an inclusion proof")
                content = cbor2.loads(proofs[0])
                tree_size, leaf_index, inclusion = content
                report.ok(tree_size == len(records), label + " tree size matches the chain")
                report.ok(leaf_index == expected_index, label + " receipt is for that record")
                root = rfc9162.root_from_inclusion(entries[leaf_index], leaf_index, tree_size, inclusion)
                verify_detached(receipt, keys, root)
                report.ok(True, label + " inclusion proof and receipt signature")
                if expected_root is not None:
                    report.ok("sha256:" + b64(root) == expected_root, label + " checkpoint head is the Merkle root")
        except Exception as exc:
            report.ok(False, label + " failed: " + (str(exc) or exc.__class__.__name__))


def verify_bundle(root):
    bundle = Bundle(root)
    schema = load_json(REPO / "schema" / "ker-v0.2.schema.json")
    profile_schema = load_json(REPO / "schema" / "profile-v0.2.schema.json")
    check_manifest(bundle)
    keys, threshold, witness = key_map(bundle)
    bundle.report.ok(bool(witness.get("operator")), "witness key set names an operator")
    profile = check_profile(bundle, profile_schema)
    watches = check_watch(bundle, keys, schema)
    raws = raw_index(bundle)
    records = check_records(bundle, keys, schema, watches, raws)
    if profile is not None:
        check_profile_observations(bundle, profile, records, watches)
    check_checkpoints(bundle, keys, schema, records, threshold)
    check_unanchored_checkpoints(bundle, keys, schema, records)
    check_answers(bundle, schema, profile, records, watches)
    check_level2(bundle, records, keys)
    check_negative(bundle, keys, schema, profile_schema)
    return bundle.report


def print_report(root, report):
    print(root)
    if report.failed:
        for message in report.failed:
            print("fail:", message)
    for message in report.unchecked:
        print("not checked:", message)
    if report.failed:
        print("failed: %d, passed: %d" % (len(report.failed), report.passed))
    else:
        print("ok: %d checks" % report.passed)


def main(argv):
    targets = [Path(item) for item in argv[1:]] or list(DEFAULT_BUNDLES)
    failed = False
    for target in targets:
        report = verify_bundle(target)
        print_report(target, report)
        if report.failed:
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
