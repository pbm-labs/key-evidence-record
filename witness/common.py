"""Shared helpers for the local witness. Test keys only."""

from __future__ import annotations

import base64
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives.asymmetric import ed25519

REPO = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent
PRIVATE = HERE / "private"
sys.path.insert(0, str(REPO / "verifier"))
import verify  # noqa: E402

WITNESS = "https://witness.local"
OPERATOR = "Local test witness (TEST)"
ADAPTER = {"name": "auctaine-oidc-keys", "version": "0.0.0-test"}
DID_ADAPTER = {"name": "did-web", "version": "0.0.0-test"}
DIRECTORY_ADAPTER = {"name": "http-message-signatures-directory", "version": "0.0.0-test"}


def now():
    moment = datetime.now(timezone.utc)
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if moment.microsecond:
        text += ".%06d" % moment.microsecond
    return text + "Z"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text):
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2) + "\n")


def sign_cose(private, kid, payload, subject=None, witness=WITNESS):
    if isinstance(payload, (dict, list)):
        body = verify.jcs(payload).encode()
    else:
        body = payload
    header = {1: -8, 3: "application/json", 4: kid.encode()}
    claims = {1: witness}
    if subject:
        claims[2] = subject
    header[15] = claims
    protected = cbor2.dumps(header, canonical=True)
    signed = cbor2.dumps(["Signature1", protected, b"", body], canonical=True)
    signature = private.sign(signed)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, body, signature]), canonical=True)


def sign_countersign(private, kid, checkpoint_hash):
    body = checkpoint_hash.encode()
    header = {1: -8, 3: "application/json", 4: kid.encode()}
    protected = cbor2.dumps(header, canonical=True)
    signed = cbor2.dumps(["Signature1", protected, b"", body], canonical=True)
    signature = private.sign(signed)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, body, signature]), canonical=True)


def load_private(entry):
    return ed25519.Ed25519PrivateKey.from_private_bytes(b64d(entry["d"]))


def new_ed25519(kid, use, operator=None):
    private = ed25519.Ed25519PrivateKey.generate()
    entry = {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "use": use,
        "x": b64(private.public_key().public_bytes_raw()),
        "d": b64(private.private_bytes_raw()),
        "validFrom": now(),
    }
    if operator:
        entry["operator"] = operator
    return entry, private
