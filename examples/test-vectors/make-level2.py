#!/usr/bin/env python3
"""Write a verifiable Level 2 receipt for record 01. TEST KEYS ONLY.

The Merkle leaf is the Level 1 record bytes. The receipt is an RFC 9942
inclusion receipt with a detached payload. The Level 1 records and
checkpoints stay as they are.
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
import rfc9162  # noqa: E402

KID = "w-receipt-1"


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    elif isinstance(data, str):
        path.write_text(data)
    else:
        path.write_text(json.dumps(data, indent=2) + "\n")


def refresh_bundle():
    manifest = json.loads((HERE / "bundle.json").read_text())
    files = []
    for entry in manifest["files"]:
        path = HERE / entry["path"]
        files.append({
            "path": entry["path"],
            "role": entry.get("role", "other"),
            "sha256": verify.sha256_hash(path.read_bytes()),
        })
    known = {entry["path"] for entry in files}
    for extra, role in (
        ("level2/checkpoint.cose", "other"),
        ("level2/checkpoint.payload.json", "other"),
    ):
        if extra not in known and (HERE / extra).exists():
            files.append({
                "path": extra,
                "role": role,
                "sha256": verify.sha256_hash((HERE / extra).read_bytes()),
            })
    files.sort(key=lambda item: item["path"])
    manifest["files"] = files
    write(HERE / "bundle.json", manifest)


def main():
    records = []
    for path in sorted((HERE / "records").glob("*.cose")):
        records.append(path.read_bytes())
    keys_path = HERE / "witness-keys.json"
    keys = json.loads(keys_path.read_text())
    existing = next((entry for entry in keys["keys"] if entry["kid"] == KID), None)
    private_path = HERE / "level2" / ".receipt-key"
    if private_path.exists():
        private = ed25519.Ed25519PrivateKey.from_private_bytes(private_path.read_bytes())
    else:
        private = ed25519.Ed25519PrivateKey.generate()
        private_path.parent.mkdir(parents=True, exist_ok=True)
        private_path.write_bytes(private.private_bytes_raw())
        private_path.chmod(0o600)
    public = {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": KID,
        "use": "log-signing",
        "x": verify.b64(private.public_key().public_bytes_raw()),
        "validFrom": "2026-11-01T00:00:00Z",
    }
    if existing:
        keys["keys"] = [public if entry["kid"] == KID else entry for entry in keys["keys"]]
    else:
        keys["keys"].append(public)
    write(keys_path, keys)

    root = rfc9162.merkle_root(records)
    path = rfc9162.inclusion_path(0, records)
    proof = cbor2.dumps([len(records), 0, path], canonical=True)
    protected = cbor2.dumps({1: -8, 4: KID.encode(), 395: 1}, canonical=True)
    unprotected = {396: {-1: [proof]}}
    signed = cbor2.dumps(["Signature1", protected, b"", root], canonical=True)
    signature = private.sign(signed)
    receipt = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, None, signature]), canonical=True)

    level1 = records[0]
    tag = cbor2.loads(level1)
    protected_rec, _, payload, signature_rec = tag.value
    level2 = cbor2.dumps(
        cbor2.CBORTag(18, [protected_rec, {394: [receipt]}, payload, signature_rec]),
        canonical=True,
    )
    write(HERE / "level2" / "01-with-receipt.cose", level2)

    checkpoint = {
        "witness": keys["witness"],
        "head": "sha256:" + verify.b64(root),
        "size": len(records),
        "issuedAt": "2026-12-11T00:00:00Z",
    }
    body = verify.jcs(checkpoint).encode()
    header = {1: -8, 3: "application/json", 4: KID.encode()}
    header[15] = {1: keys["witness"]}
    protected_cp = cbor2.dumps(header, canonical=True)
    signed_cp = cbor2.dumps(["Signature1", protected_cp, b"", body], canonical=True)
    checkpoint_raw = cbor2.dumps(
        cbor2.CBORTag(18, [protected_cp, {}, body, private.sign(signed_cp)]),
        canonical=True,
    )
    write(HERE / "level2" / "checkpoint.cose", checkpoint_raw)
    write(HERE / "level2" / "checkpoint.payload.json", checkpoint)
    refresh_bundle()
    print(HERE / "level2")
    print("root", checkpoint["head"])


if __name__ == "__main__":
    main()
