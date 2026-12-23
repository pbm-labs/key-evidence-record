#!/usr/bin/env python3
"""Local Level 1 witness.

Fetches one public key directory, signs an Observation for each key, and
writes a bundle the reference verifier can check. Test keys only. The
private keys stay in witness/private/, which is not committed. The bundle
has a signed checkpoint and no anchor: nothing outside this machine has
said the checkpoint existed by a given time.

  python3 witness/observe.py
  python3 witness/observe.py --source https://www.googleapis.com/oauth2/v3/certs
  python3 verifier/verify.py examples/witness-local
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import cbor2
from cryptography.hazmat.primitives.asymmetric import ed25519

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "verifier"))
import asof  # noqa: E402
import verify  # noqa: E402

DEFAULT_SOURCE = "https://www.googleapis.com/oauth2/v3/certs"
DEFAULT_OUT = REPO / "examples" / "witness-local"
PRIVATE = Path(__file__).resolve().parent / "private" / "keys.json"
WITNESS = "https://witness.local"
OPERATOR = "Local test witness (TEST)"
ADAPTER = {"name": "local-jwks", "version": "0.0.0-test"}


def now():
    moment = datetime.now(timezone.utc).replace(microsecond=0)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text):
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def load_or_create_keys():
    if PRIVATE.exists():
        stored = json.loads(PRIVATE.read_text())
        keys = {}
        for entry in stored["keys"]:
            keys[entry["kid"]] = ed25519.Ed25519PrivateKey.from_private_bytes(b64d(entry["d"]))
        return stored, keys
    PRIVATE.parent.mkdir(parents=True, exist_ok=True)
    entries = []
    keys = {}
    for kid, use in (("local-rec-1", "record-signing"), ("local-log-1", "log-signing")):
        private = ed25519.Ed25519PrivateKey.generate()
        raw = private.private_bytes_raw()
        public = private.public_key().public_bytes_raw()
        entries.append({
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": kid,
            "use": use,
            "x": b64(public),
            "d": b64(raw),
            "validFrom": now(),
        })
        keys[kid] = private
    stored = {
        "_note": "TEST KEYS ONLY. Private keys for the local witness. Do not commit.",
        "witness": WITNESS,
        "operator": OPERATOR,
        "keys": entries,
    }
    PRIVATE.write_text(json.dumps(stored, indent=2) + "\n")
    PRIVATE.chmod(0o600)
    return stored, keys


def public_key_set(stored):
    keys = []
    for entry in stored["keys"]:
        keys.append({
            "kty": entry["kty"],
            "crv": entry["crv"],
            "kid": entry["kid"],
            "use": entry["use"],
            "x": entry["x"],
            "validFrom": entry["validFrom"],
        })
    return {
        "_note": "TEST KEYS ONLY. Public half of the local witness key set.",
        "witness": stored["witness"],
        "operator": stored["operator"],
        "keys": keys,
    }


def sign_cose(private, kid, payload, subject):
    body = verify.jcs(payload).encode()
    header = {1: -8, 3: "application/json", 4: kid.encode(), 15: {1: WITNESS, 2: subject}}
    protected = cbor2.dumps(header, canonical=True)
    signed = cbor2.dumps(["Signature1", protected, b"", body], canonical=True)
    signature = private.sign(signed)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, body, signature]), canonical=True)


def fetch(url):
    current = url
    fetched_at = now()
    leaf = None
    status = None
    body = b""
    for _ in range(5):
        parsed = urlparse(current)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("source must be an https URI")
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        context = ssl.create_default_context()
        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, context=context, timeout=20)
        try:
            conn.request("GET", path, headers={"Accept": "application/json", "Host": parsed.hostname})
            if conn.sock is not None:
                leaf = conn.sock.getpeercert(binary_form=True)
            response = conn.getresponse()
            status = response.status
            body = response.read()
            location = response.getheader("Location")
        finally:
            conn.close()
        if status in (301, 302, 303, 307, 308) and location:
            current = location if location.startswith("https://") else current
            if not location.startswith("https://"):
                raise ValueError("redirect is not https")
            continue
        return {
            "fetchedAt": fetched_at,
            "finalUri": current,
            "httpStatus": status,
            "body": body,
            "leaf": leaf,
        }
    raise ValueError("too many redirects")


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data if isinstance(data, str) else json.dumps(data, indent=2) + "\n")


def manifest_entry(root, relative, role):
    raw = (root / relative).read_bytes()
    return {"path": relative, "role": role, "sha256": verify.sha256_hash(raw)}


def build(source, out):
    stored, private = load_or_create_keys()
    if out.exists():
        for path in sorted(out.rglob("*"), reverse=True):
            if path.is_file():
                path.unlink()
            elif path.is_dir():
                path.rmdir()
    out.mkdir(parents=True, exist_ok=True)

    subject = "https://" + urlparse(source).hostname
    started = now()
    watch = {
        "version": "0.2",
        "sourceUri": source,
        "subject": subject,
        "declaredInterval": "PT1H",
        "startedAt": started,
    }
    watch_raw = sign_cose(private["local-rec-1"], "local-rec-1", watch, subject)
    watch_hash = verify.sha256_hash(watch_raw)
    write(out / "watch" / "source.cose", watch_raw)
    write(out / "watch" / "source.payload.json", watch)

    unavailable = None
    fetched = None
    try:
        fetched = fetch(source)
    except (OSError, ValueError, socket.timeout, ssl.SSLError) as exc:
        unavailable = str(exc) or exc.__class__.__name__

    records = []
    prev = None
    recorded = now()

    def add_record(payload, name):
        nonlocal prev
        payload = dict(payload)
        payload["prev"] = prev
        raw = sign_cose(private["local-rec-1"], "local-rec-1", payload, subject)
        digest = verify.sha256_hash(raw)
        write(out / "records" / (name + ".cose"), raw)
        write(out / "records" / (name + ".payload.json"), payload)
        records.append({"path": out / "records" / (name + ".cose"), "hash": digest, "payload": payload, "raw": raw})
        prev = digest

    if unavailable or fetched is None or fetched["httpStatus"] != 200:
        reason = "other"
        detail = unavailable or ("http status " + str(fetched["httpStatus"] if fetched else "none"))
        if fetched and fetched["httpStatus"] and fetched["httpStatus"] >= 400:
            reason = "http-error"
        payload = {
            "version": "0.2",
            "type": "observation",
            "subject": subject,
            "recordedAt": recorded,
            "sourceUri": source,
            "fetchedAt": fetched["fetchedAt"] if fetched else started,
            "status": "unavailable",
            "reason": reason,
            "reasonDetail": detail,
            "watchDeclarationHash": watch_hash,
            "adapter": ADAPTER,
        }
        if fetched:
            payload["finalUri"] = fetched["finalUri"]
            payload["httpStatus"] = fetched["httpStatus"]
            if fetched.get("leaf"):
                write(out / "raw" / "tls-leaf.der", fetched["leaf"])
                payload["tlsCertFingerprint"] = verify.sha256_hash(fetched["leaf"])
        add_record(payload, "01-unavailable")
    else:
        write(out / "raw" / "jwks.json", fetched["body"])
        document_hash = verify.sha256_hash(fetched["body"])
        tls_hash = None
        if fetched.get("leaf"):
            write(out / "raw" / "tls-leaf.der", fetched["leaf"])
            tls_hash = verify.sha256_hash(fetched["leaf"])
        try:
            doc = json.loads(fetched["body"])
            keys = doc.get("keys") if isinstance(doc, dict) else None
        except ValueError:
            keys = None
        if not isinstance(keys, list) or not keys:
            add_record({
                "version": "0.2",
                "type": "observation",
                "subject": subject,
                "recordedAt": recorded,
                "sourceUri": source,
                "fetchedAt": fetched["fetchedAt"],
                "status": "unavailable",
                "reason": "other",
                "reasonDetail": "response is not a JWKS",
                "watchDeclarationHash": watch_hash,
                "adapter": ADAPTER,
                "finalUri": fetched["finalUri"],
                "httpStatus": fetched["httpStatus"],
            }, "01-unavailable")
        else:
            prints = []
            for key in keys:
                if isinstance(key, dict):
                    value = verify.thumbprint(key)
                    if value and value not in prints:
                        prints.append(value)
            if not prints:
                raise SystemExit("the key set has no key this witness can fingerprint")
            for index, fingerprint in enumerate(prints, start=1):
                payload = {
                    "version": "0.2",
                    "type": "observation",
                    "subject": subject,
                    "recordedAt": recorded,
                    "sourceUri": source,
                    "fetchedAt": fetched["fetchedAt"],
                    "status": "present",
                    "keyFingerprint": fingerprint,
                    "keyFingerprintKind": "jwk-thumbprint",
                    "documentHash": document_hash,
                    "watchDeclarationHash": watch_hash,
                    "adapter": ADAPTER,
                    "finalUri": fetched["finalUri"],
                    "httpStatus": fetched["httpStatus"],
                }
                if tls_hash:
                    payload["tlsCertFingerprint"] = tls_hash
                add_record(payload, "%02d-present" % index)

    checkpoint = {
        "witness": WITNESS,
        "head": records[-1]["hash"],
        "size": len(records),
        "issuedAt": now(),
    }
    checkpoint_raw = sign_cose(private["local-log-1"], "local-log-1", checkpoint, subject)
    write(out / "checkpoint.cose", checkpoint_raw)
    write(out / "checkpoint.payload.json", checkpoint)
    write(out / "witness-keys.json", public_key_set(stored))

    prefix = "https://witness.local/records/"
    watches = {watch_hash: watch}
    answer = asof.recompute(
        records, watches, [], None, records[-1]["payload"]["recordedAt"],
        None, prefix, subject, None,
    )
    write(out / "asof-answer.json", answer)
    write(out / "README.md", (
        "# Local witness bundle\n\n"
        "TEST KEYS ONLY. Produced by `python3 witness/observe.py`.\n\n"
        "This bundle records one fetch of `%s`. "
        "The checkpoint is signed. It has no anchor, so a verifier reports the anchor as not checked. "
        "A pass means these bytes check out. It does not mean a production witness saw the key.\n\n"
        "```sh\npython3 verifier/verify.py examples/witness-local\n```\n"
    ) % source)

    files = []
    for path in sorted(out.rglob("*")):
        if not path.is_file() or path.name == "bundle.json":
            continue
        relative = path.relative_to(out).as_posix()
        role = "other"
        if relative.startswith("records/") and relative.endswith(".cose"):
            role = "record"
        elif relative.startswith("records/"):
            role = "record payload (readable copy)"
        elif relative.startswith("watch/") and relative.endswith(".cose"):
            role = "watch declaration"
        elif relative.startswith("raw/"):
            role = "raw response or proof"
        files.append(manifest_entry(out, relative, role))
    bundle = {
        "_note": "Non-normative bundle layout for the local witness. Locations under https://witness.local/records/NN map to records/NN-*.cose.",
        "witnessKeySet": "witness-keys.json",
        "files": files,
    }
    write(out / "bundle.json", bundle)
    return out


def main(argv):
    parser = argparse.ArgumentParser(description="Fetch a public key directory and write a local Level 1 bundle.")
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv[1:])
    out = build(args.source, Path(args.out))
    print(out)
    print("private keys:", PRIVATE)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
