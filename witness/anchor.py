"""Test anchors for the local witness: a TSA token and a countersign set.

TEST KEYS ONLY. The TSA and the cosigners are generated on this machine.
They stand in for the outside archive Bill's design keeps apart from the
service that signs the records.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path

import cbor2

from common import PRIVATE, b64, now, sign_countersign, write

TSA_DIR = PRIVATE / "tsa"
COSIGN_PATH = PRIVATE / "cosigners.json"


def ensure_tsa():
    TSA_DIR.mkdir(parents=True, exist_ok=True)
    root_key = TSA_DIR / "root.key"
    root_pem = TSA_DIR / "root.pem"
    tsa_key = TSA_DIR / "tsa.key"
    tsa_pem = TSA_DIR / "tsa.pem"
    if root_pem.exists() and tsa_pem.exists():
        return
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", str(root_key), "-out", str(root_pem), "-days", "365", "-nodes",
            "-subj", "/CN=KER local TSA root TEST ONLY",
        ],
        check=True, capture_output=True,
    )
    csr = TSA_DIR / "tsa.csr"
    subprocess.run(
        [
            "openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", str(tsa_key), "-out", str(csr), "-nodes",
            "-subj", "/CN=KER local TSA TEST ONLY",
        ],
        check=True, capture_output=True,
    )
    ext = TSA_DIR / "tsa.ext"
    ext.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature\n"
        "extendedKeyUsage=critical,timeStamping\n"
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(csr), "-CA", str(root_pem),
            "-CAkey", str(root_key), "-CAcreateserial", "-out", str(tsa_pem),
            "-days", "365", "-extfile", str(ext),
        ],
        check=True, capture_output=True,
    )


def stamp(data, out_path):
    ensure_tsa()
    digest = __import__("hashlib").sha256(data).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        query = Path(tmp) / "query.tsq"
        subprocess.run(
            ["openssl", "ts", "-query", "-digest", digest, "-sha256", "-cert", "-out", str(query)],
            check=True, capture_output=True,
        )
        subprocess.run(
            [
                "openssl", "ts", "-reply",
                "-queryfile", str(query),
                "-signer", str(TSA_DIR / "tsa.pem"),
                "-inkey", str(TSA_DIR / "tsa.key"),
                "-chain", str(TSA_DIR / "root.pem"),
                "-out", str(out_path),
            ],
            check=True, capture_output=True,
        )
    return out_path.read_bytes()


def ensure_cosigners():
    from common import load_private, new_ed25519
    if COSIGN_PATH.exists():
        stored = json.loads(COSIGN_PATH.read_text())
        keys = {entry["kid"]: load_private(entry) for entry in stored["cosigners"]}
        return stored, keys
    entries = []
    keys = {}
    for index in (1, 2, 3):
        kid = "cosigner-%d" % index
        entry, private = new_ed25519(kid, "checkpoint-cosigner", "Local cosigner %d (TEST)" % index)
        entries.append(entry)
        keys[kid] = private
    stored = {
        "_note": "TEST KEYS ONLY. Private cosigner keys. Do not commit.",
        "threshold": 2,
        "cosigners": entries,
    }
    write(COSIGN_PATH, stored)
    COSIGN_PATH.chmod(0o600)
    return stored, keys


def public_cosigners(stored):
    public = []
    for entry in stored["cosigners"]:
        public.append({
            "kty": entry["kty"],
            "crv": entry["crv"],
            "kid": entry["kid"],
            "x": entry["x"],
            "operator": entry["operator"],
        })
    return {
        "_note": "TEST KEYS ONLY. A verifier must already trust these cosigners.",
        "threshold": stored["threshold"],
        "cosigners": public,
    }


def countersign(checkpoint_hash, keys, kids=("cosigner-1", "cosigner-2")):
    items = [sign_countersign(keys[kid], kid, checkpoint_hash) for kid in kids]
    return cbor2.dumps(items, canonical=True)


def copy_tsa_trust(bundle_trust):
    ensure_tsa()
    bundle_trust.mkdir(parents=True, exist_ok=True)
    write(bundle_trust / "tsa-root.pem", (TSA_DIR / "root.pem").read_bytes())
    write(bundle_trust / "tsa.pem", (TSA_DIR / "tsa.pem").read_bytes())
