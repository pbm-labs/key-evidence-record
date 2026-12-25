"""Anchors for the local witness: a TSA token and a countersign set.

TEST KEYS ONLY for the witness and the cosigners. Checkpoints are stamped
by DigiCert's public RFC 3161 service when that service answers. The local
TSA is the fallback, and it stays in the trust files so earlier tokens
still verify.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import cbor2

from common import HERE, PRIVATE, b64, now, sign_countersign, write

TSA_DIR = PRIVATE / "tsa"
COSIGN_PATH = PRIVATE / "cosigners.json"
PUBLIC_TSA = "http://timestamp.digicert.com"
PUBLIC_TSA_ROOT = HERE / "trust" / "digicert-g4.pem"
FREETSA_URL = "https://freetsa.org/tsr"
FREETSA_ROOT = HERE / "trust" / "freetsa-cacert.pem"
FREETSA_TSA = HERE / "trust" / "freetsa-tsa.pem"
LOCAL_TSA_ISSUER = "KER local TSA TEST ONLY"
PUBLIC_TSA_ISSUER = "DigiCert"
FREETSA_ISSUER = "FreeTSA"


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


def _query(digest, path):
    subprocess.run(
        ["openssl", "ts", "-query", "-digest", digest, "-sha256", "-cert", "-out", str(path)],
        check=True, capture_output=True,
    )


def stamp_local(data, out_path):
    ensure_tsa()
    digest = hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        query = Path(tmp) / "query.tsq"
        _query(digest, query)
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


def stamp_remote(data, out_path, url):
    digest = hashlib.sha256(data).hexdigest()
    with tempfile.TemporaryDirectory() as tmp:
        query = Path(tmp) / "query.tsq"
        _query(digest, query)
        request = urllib.request.Request(
            url,
            data=query.read_bytes(),
            headers={"Content-Type": "application/timestamp-query"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read()
    if not body:
        raise RuntimeError("public TSA returned an empty reply")
    out_path.write_bytes(body)
    granted = subprocess.run(
        ["openssl", "ts", "-reply", "-in", str(out_path), "-text"],
        capture_output=True, text=True,
    )
    if granted.returncode != 0 or "Status: Granted" not in granted.stdout:
        raise RuntimeError("public TSA did not grant the stamp")
    return body


def stamp_public(data, out_path):
    return stamp_remote(data, out_path, PUBLIC_TSA)


def stamp_freetsa(data, out_path):
    return stamp_remote(data, out_path, FREETSA_URL)


def stamp(data, out_path):
    """Stamp with the public TSA. Fall back to the local test TSA."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        token = stamp_public(data, out_path)
        return token, PUBLIC_TSA_ISSUER
    except (OSError, RuntimeError, urllib.error.URLError, subprocess.CalledProcessError):
        token = stamp_local(data, out_path)
        return token, LOCAL_TSA_ISSUER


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
    roots = (TSA_DIR / "root.pem").read_bytes()
    if PUBLIC_TSA_ROOT.exists():
        roots += b"\n" + PUBLIC_TSA_ROOT.read_bytes()
    if FREETSA_ROOT.exists():
        roots += b"\n" + FREETSA_ROOT.read_bytes()
    untrusted = (TSA_DIR / "tsa.pem").read_bytes()
    if FREETSA_TSA.exists():
        untrusted += b"\n" + FREETSA_TSA.read_bytes()
    write(bundle_trust / "tsa-root.pem", roots)
    write(bundle_trust / "tsa.pem", untrusted)
