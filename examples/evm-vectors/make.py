#!/usr/bin/env python3
"""Generate the evm-receipt-proof test bundle. TEST KEYS ONLY.

The chain is a local two-transaction block. The second transaction carries
the checkpoint hash. Nothing here is a public chain.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives.asymmetric import ed25519

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "verifier"))
import verify  # noqa: E402
import evm  # noqa: E402

WITNESS = "https://witness.example.org"
SUBJECT = "https://agent.example.com"
CHAIN_ID = 31337


def b64(data):
    return verify.b64(data)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    elif isinstance(data, str):
        path.write_text(data)
    else:
        path.write_text(json.dumps(data, indent=2) + "\n")


def sign_cose(private, kid, payload):
    body = verify.jcs(payload).encode()
    header = {1: -8, 3: "application/json", 4: kid.encode()}
    claims = {1: WITNESS, 2: SUBJECT}
    header[15] = claims
    protected = cbor2.dumps(header, canonical=True)
    signed = cbor2.dumps(["Signature1", protected, b"", body], canonical=True)
    signature = private.sign(signed)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, body, signature]), canonical=True)


def public_entry(private, kid, use):
    raw = private.public_key().public_bytes_raw()
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": use, "x": b64(raw)}


def legacy_tx(nonce, data):
    # A well-formed legacy transaction. The verifier checks the data field
    # and the receipt proof; it does not recover the sender.
    return evm.rlp_encode([nonce, 1, 21000, b"\x11" * 20, 0, data, 27, 1, 1])


def main():
    rec = ed25519.Ed25519PrivateKey.generate()
    log = ed25519.Ed25519PrivateKey.generate()
    agent = ed25519.Ed25519PrivateKey.generate()
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64(agent.public_key().public_bytes_raw())}
    jwks = json.dumps({"keys": [jwk]}, separators=(",", ":")).encode()
    fingerprint = verify.thumbprint(jwk)
    document_hash = verify.sha256_hash(jwks)
    leaf = b"KER evm test tls leaf"
    tls_hash = verify.sha256_hash(leaf)

    watch = {
        "version": "0.2",
        "sourceUri": "https://agent.example.com/.well-known/keys.json",
        "subject": SUBJECT,
        "declaredInterval": "PT6H",
        "startedAt": "2026-12-01T00:00:00Z",
    }
    watch_raw = sign_cose(rec, "evm-rec-1", watch)
    watch_hash = verify.sha256_hash(watch_raw)

    observation = {
        "version": "0.2",
        "type": "observation",
        "subject": SUBJECT,
        "recordedAt": "2026-12-01T00:00:07Z",
        "prev": None,
        "sourceUri": watch["sourceUri"],
        "fetchedAt": "2026-12-01T00:00:05Z",
        "status": "present",
        "adapter": {"name": "example-jwks", "version": "1.0.0"},
        "watchDeclarationHash": watch_hash,
        "keyFingerprint": fingerprint,
        "documentHash": document_hash,
        "finalUri": watch["sourceUri"],
        "httpStatus": 200,
        "tlsCertFingerprint": tls_hash,
    }
    record_raw = sign_cose(rec, "evm-rec-1", observation)
    record_hash = verify.sha256_hash(record_raw)

    checkpoint = {
        "witness": WITNESS,
        "head": record_hash,
        "size": 1,
        "issuedAt": "2026-12-01T00:01:00Z",
    }
    checkpoint_raw = sign_cose(log, "evm-log-1", checkpoint)
    checkpoint_hash = verify.sha256_hash(checkpoint_raw)

    other = legacy_tx(0, b"other")
    anchoring = legacy_tx(1, checkpoint_hash.encode())
    receipts = [
        evm.rlp_encode([1, 21000, b"\x00" * 256, []]),
        evm.rlp_encode([1, 42000, b"\x00" * 256, []]),
    ]
    pairs = [(evm.rlp_encode(i), receipts[i]) for i in range(2)]
    receipts_root = evm.trie_root(pairs)
    proof = evm.prove(pairs, evm.rlp_encode(1))
    header = [
        b"\x00" * 32,
        evm.keccak256(evm.rlp_encode([])),
        b"\x22" * 20,
        b"\x33" * 32,
        b"\x44" * 32,
        receipts_root,
        b"\x00" * 256,
        1,
        1,
        8_000_000,
        42000,
        1_767_000_000,
        b"KER evm test",
        b"\x00" * 32,
        b"\x00" * 8,
    ]
    header_rlp = evm.rlp_encode(header)
    block_hash = evm.keccak256(header_rlp)
    proof_map = {
        1: CHAIN_ID,
        2: block_hash,
        3: header_rlp,
        4: anchoring,
        5: receipts[1],
        6: proof,
        7: receipts_root,
    }
    proof_bytes = cbor2.dumps(proof_map, canonical=True)

    profile = {
        "profileVersion": "0.2-draft",
        "name": "evm-anchor-example",
        "description": "Neutral example that accepts an evm-receipt-proof. TEST ONLY.",
        "kerVersion": "0.2",
        "subjectForms": ["https-origin"],
        "facts": ["observation"],
        "requiredObservationFields": [
            "adapter", "finalUri", "httpStatus", "tlsCertFingerprint", "watchDeclarationHash",
        ],
        "sourceFormats": [{"format": "jwks", "adapters": ["example-jwks"]}],
        "anchorTypes": ["evm-receipt-proof"],
        "maxDeclaredInterval": "PT6H",
        "axes": {
            "time": {"minAnchors": 1},
            "authorization": {"acceptedModes": ["observed-only"], "allowNone": True},
        },
        "decisionClasses": [{"name": "routine", "maxObservationAge": "PT24H"}],
    }

    # Clear generated files but keep this script and the README.
    for path in HERE.rglob("*"):
        if path.is_file() and path.name not in ("make.py", "README.md"):
            path.unlink()

    write(HERE / "witness-keys.json", {
        "_note": "TEST KEYS ONLY. Public half of the evm vector witness.",
        "witness": WITNESS,
        "operator": "Example Witness Operator (TEST)",
        "keys": [public_entry(rec, "evm-rec-1", "record-signing"), public_entry(log, "evm-log-1", "log-signing")],
    })
    write(HERE / "watch" / "idp.cose", watch_raw)
    write(HERE / "watch" / "idp.payload.json", watch)
    write(HERE / "records" / "01-present.cose", record_raw)
    write(HERE / "records" / "01-present.payload.json", observation)
    write(HERE / "raw" / "jwks.json", jwks)
    write(HERE / "raw" / "tls-leaf.der", leaf)
    write(HERE / "checkpoint.cose", checkpoint_raw)
    write(HERE / "checkpoint.payload.json", checkpoint)
    write(HERE / "anchors" / "checkpoint-evm-receipt-proof.cbor", proof_bytes)
    write(HERE / "trust" / "evm-block-hash", block_hash.hex() + "\n")
    write(HERE / "profile.json", profile)
    anchored = {
        "checkpointCose": b64(checkpoint_raw),
        "checkpointHash": checkpoint_hash,
        "checkpoint": checkpoint,
        "anchors": [{
            "type": "evm-receipt-proof",
            "issuer": "local test chain 31337 (TEST)",
            "anchoredAt": "2026-12-01T00:02:00Z",
            "anchoredHash": checkpoint_hash,
            "proofHash": verify.sha256_hash(proof_bytes),
        }],
    }
    write(HERE / "anchored-checkpoint.json", anchored)

    files = []
    for path in sorted(HERE.rglob("*")):
        if not path.is_file() or path.name in ("bundle.json", "make.py", "README.md"):
            continue
        relative = path.relative_to(HERE).as_posix()
        files.append({"path": relative, "sha256": verify.sha256_hash(path.read_bytes())})
    write(HERE / "bundle.json", {
        "_note": "Non-normative bundle layout for the evm-receipt-proof vector. Locations under https://evidence.example.com/evm/records/NN map to records/NN-*.cose.",
        "witnessKeySet": "witness-keys.json",
        "profile": "profile.json",
        "checkpoints": ["anchored-checkpoint.json"],
        "files": files,
    })
    print(HERE)
    print("block", block_hash.hex())
    print("checkpoint", checkpoint_hash)


if __name__ == "__main__":
    main()
