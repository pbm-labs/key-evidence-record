#!/usr/bin/env python3
"""Local Level 1 witness, shaped for the Auctaine sign-in audit profile.

Starts a local example identity provider, reads its discovery document and
then the jwks_uri, signs one Observation per key on each read, and writes a
bundle the reference verifier can check. After the first reads the provider
replaces its key, so the later records show the old key absent and the new
key present. The checkpoint is anchored with a test TSA token and a
countersign set.

Test keys only. Private keys stay in witness/private/.

  python3 witness/observe.py
  python3 verifier/verify.py examples/witness-local
"""

from __future__ import annotations

import argparse
import http.client
import json
import shutil
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from common import (
    ADAPTER, OPERATOR, PRIVATE, REPO, WITNESS, b64, load_private, new_ed25519,
    now, sign_cose, verify, write,
)
from anchor import (
    copy_tsa_trust, countersign, ensure_cosigners, public_cosigners, stamp,
)
from idp import CERT, ISSUER, serve, rotate
import asof

DEFAULT_OUT = REPO / "examples" / "witness-local"
PROFILE = REPO / "examples" / "auctaine-sign-in-audit.json"
READS_BEFORE_ROTATION = 3
READS_AFTER_ROTATION = 2
PAUSE_SECONDS = 1


def load_or_create_keys():
    path = PRIVATE / "keys.json"
    if path.exists():
        stored = json.loads(path.read_text())
        keys = {entry["kid"]: load_private(entry) for entry in stored["keys"]}
        return stored, keys
    entries = []
    keys = {}
    for kid, use in (("local-rec-1", "record-signing"), ("local-log-1", "log-signing")):
        entry, private = new_ed25519(kid, use)
        entries.append(entry)
        keys[kid] = private
    stored = {
        "_note": "TEST KEYS ONLY. Private keys for the local witness. Do not commit.",
        "witness": WITNESS,
        "operator": OPERATOR,
        "keys": entries,
    }
    write(path, stored)
    path.chmod(0o600)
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


def ssl_context():
    context = ssl.create_default_context()
    context.load_verify_locations(CERT)
    context.check_hostname = False
    return context


def fetch(url):
    current = url
    fetched_at = now()
    leaf = None
    status = None
    body = b""
    context = ssl_context()
    for _ in range(5):
        parsed = urlparse(current)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn = http.client.HTTPSConnection(
            parsed.hostname, parsed.port or 443, context=context, timeout=20,
        )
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
            if not location.startswith("https://"):
                raise ValueError("redirect is not https")
            current = location
            continue
        return {
            "fetchedAt": fetched_at,
            "finalUri": current,
            "httpStatus": status,
            "body": body,
            "leaf": leaf,
        }
    raise ValueError("too many redirects")


def fingerprints_of(body):
    doc = json.loads(body)
    prints = []
    for key in doc.get("keys") or []:
        value = verify.thumbprint(key)
        if value and value not in prints:
            prints.append(value)
    return prints


def manifest_entry(root, relative, role):
    raw = (root / relative).read_bytes()
    return {"path": relative, "role": role, "sha256": verify.sha256_hash(raw)}


def clear_out(out):
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)


def build(out, reads_before, reads_after, pause):
    stored, private = load_or_create_keys()
    cosigner_store, cosigner_keys = ensure_cosigners()
    clear_out(out)
    server = serve()
    try:
        discovery = fetch(ISSUER + "/.well-known/openid-configuration")
        write(out / "raw" / "discovery.json", discovery["body"])
        source = json.loads(discovery["body"])["jwks_uri"]
        subject = json.loads(discovery["body"])["issuer"]
        started = now()
        watch = {
            "version": "0.2",
            "sourceUri": source,
            "subject": subject,
            "declaredInterval": "PT1M",
            "startedAt": started,
        }
        watch_raw = sign_cose(private["local-rec-1"], "local-rec-1", watch, subject)
        watch_hash = verify.sha256_hash(watch_raw)
        write(out / "watch" / "idp.cose", watch_raw)
        write(out / "watch" / "idp.payload.json", watch)

        records = []
        prev = None
        seen = []
        read_index = 0

        def add_record(payload, name):
            nonlocal prev
            payload = dict(payload)
            payload["prev"] = prev
            raw = sign_cose(private["local-rec-1"], "local-rec-1", payload, subject)
            digest = verify.sha256_hash(raw)
            write(out / "records" / (name + ".cose"), raw)
            write(out / "records" / (name + ".payload.json"), payload)
            records.append({
                "path": out / "records" / (name + ".cose"),
                "hash": digest,
                "payload": payload,
                "raw": raw,
            })
            prev = digest
            return records[-1]

        def observe_once():
            nonlocal read_index
            read_index += 1
            fetched = fetch(source)
            write(out / "raw" / ("jwks-%02d.json" % read_index), fetched["body"])
            if fetched.get("leaf"):
                write(out / "raw" / ("tls-leaf-%02d.der" % read_index), fetched["leaf"])
            document_hash = verify.sha256_hash(fetched["body"])
            tls_hash = verify.sha256_hash(fetched["leaf"]) if fetched.get("leaf") else None
            present = fingerprints_of(fetched["body"]) if fetched["httpStatus"] == 200 else []
            recorded = now()
            if fetched["httpStatus"] != 200 or not present:
                payload = {
                    "version": "0.2",
                    "type": "observation",
                    "subject": subject,
                    "recordedAt": recorded,
                    "sourceUri": source,
                    "fetchedAt": fetched["fetchedAt"],
                    "status": "unavailable",
                    "reason": "http-error" if fetched["httpStatus"] != 200 else "other",
                    "watchDeclarationHash": watch_hash,
                    "adapter": ADAPTER,
                    "finalUri": fetched["finalUri"],
                    "httpStatus": fetched["httpStatus"],
                }
                if tls_hash:
                    payload["tlsCertFingerprint"] = tls_hash
                add_record(payload, "%02d-unavailable" % (len(records) + 1))
                return
            for fingerprint in present:
                if fingerprint not in seen:
                    seen.append(fingerprint)
            for fingerprint in list(seen):
                status = "present" if fingerprint in present else "absent"
                payload = {
                    "version": "0.2",
                    "type": "observation",
                    "subject": subject,
                    "recordedAt": recorded,
                    "sourceUri": source,
                    "fetchedAt": fetched["fetchedAt"],
                    "status": status,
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
                add_record(payload, "%02d-%s" % (len(records) + 1, status))

        for _ in range(reads_before):
            observe_once()
            time.sleep(pause)
        rotate()
        for index in range(reads_after):
            observe_once()
            if index + 1 < reads_after:
                time.sleep(pause)

        last_observation = records[-1]
        token_path = out / "anchors" / "record-timestamp.tsr"
        token_path.parent.mkdir(parents=True, exist_ok=True)
        token = stamp(last_observation["raw"], token_path)
        stamped_at = now()
        add_record({
            "version": "0.2",
            "type": "timestamp",
            "subject": subject,
            "recordedAt": stamped_at,
            "timestampType": "timestamp-authority",
            "issuer": "KER local TSA TEST ONLY",
            "timestampedAt": stamped_at,
            "timestampedHash": last_observation["hash"],
            "receiptHash": verify.sha256_hash(token),
        }, "%02d-timestamp" % (len(records) + 1))

        checkpoint = {
            "witness": WITNESS,
            "head": records[-1]["hash"],
            "size": len(records),
            "issuedAt": now(),
        }
        checkpoint_raw = sign_cose(private["local-log-1"], "local-log-1", checkpoint, subject)
        write(out / "checkpoint.cose", checkpoint_raw)
        write(out / "checkpoint.payload.json", checkpoint)
        checkpoint_hash = verify.sha256_hash(checkpoint_raw)

        countersign_bytes = countersign(checkpoint_hash, cosigner_keys)
        write(out / "anchors" / "checkpoint-countersign.cbor", countersign_bytes)
        checkpoint_token = stamp(checkpoint_raw, out / "anchors" / "checkpoint-tsa-token.tsr")
        anchored_at_countersign = now()
        anchored_at_tsa = now()
        anchored = {
            "checkpointCose": b64(checkpoint_raw),
            "checkpointHash": checkpoint_hash,
            "checkpoint": checkpoint,
            "anchors": [
                {
                    "type": "tsa-token",
                    "issuer": "KER local TSA TEST ONLY",
                    "anchoredAt": anchored_at_tsa,
                    "anchoredHash": checkpoint_hash,
                    "proofHash": verify.sha256_hash(checkpoint_token),
                },
                {
                    "type": "countersign-set",
                    "issuer": "cosigner-1, cosigner-2 of 3 (TEST)",
                    "anchoredAt": anchored_at_countersign,
                    "anchoredHash": checkpoint_hash,
                    "proofHash": verify.sha256_hash(countersign_bytes),
                },
            ],
        }
        write(out / "anchored-checkpoint.json", anchored)
        write(out / "witness-keys.json", public_key_set(stored))
        write(out / "trust" / "cosigners.json", public_cosigners(cosigner_store))
        copy_tsa_trust(out / "trust")

        profile = json.loads(PROFILE.read_text())
        profile_hash = verify.sha256_hash(verify.jcs(profile).encode())
        prefix = "https://witness.local/records/"
        watches = {watch_hash: watch}
        checkpoints = [{"size": checkpoint["size"], "anchors": anchored["anchors"]}]
        decided = records[-1]["payload"]["recordedAt"]
        for name, decision_class in (
            ("asof-high-consequence.json", "high-consequence"),
            ("asof-routine.json", "routine"),
        ):
            answer = asof.recompute(
                records, watches, checkpoints, profile, decided,
                decision_class, prefix, subject, profile_hash,
            )
            write(out / name, answer)
        cited = last_observation
        for name, decision_class in (
            ("decision-high-consequence.json", "high-consequence"),
            ("decision-routine.json", "routine"),
        ):
            write(out / name, {
                "_note": "A relying party's citation of the record it relied on.",
                "decisionId": "local-" + decision_class,
                "decidedAt": decided,
                "subject": subject,
                "decisionClass": decision_class,
                "keyFingerprint": cited["payload"]["keyFingerprint"],
                "evidence": {
                    "citation": {
                        "recordHash": cited["hash"],
                        "location": prefix + cited["path"].name[:2],
                    },
                    "profile": profile["name"],
                    "profileHash": profile_hash,
                },
            })

        write(out / "README.md", (
            "# Local witness bundle\n\n"
            "TEST KEYS ONLY. Produced by `python3 witness/observe.py`.\n\n"
            "The witness reads a local example identity provider the way the "
            "Auctaine sign-in audit profile asks: discovery document, then the "
            "`jwks_uri`, with `finalUri` after the redirect. The watch is `PT1M`, "
            "the provider's default read cadence. After the first reads the "
            "provider replaces its key. The checkpoint carries a test TSA token "
            "and a countersign set of 2 of 3.\n\n"
            "```sh\npython3 verifier/verify.py examples/witness-local\n```\n"
        ))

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
            elif relative.startswith("raw/") or relative.startswith("anchors/"):
                role = "raw response or proof"
            elif relative.startswith("trust/"):
                role = "trust root (the verifier must already trust it)"
            files.append(manifest_entry(out, relative, role))
        write(out / "bundle.json", {
            "_note": "Non-normative bundle layout for the local witness. Locations under https://witness.local/records/NN map to records/NN-*.cose.",
            "witnessKeySet": "witness-keys.json",
            "profile": "../auctaine-sign-in-audit.json",
            "checkpoints": ["anchored-checkpoint.json"],
            "files": files,
        })
        return out
    finally:
        server.shutdown()


def main(argv):
    parser = argparse.ArgumentParser(description="Watch a local example identity provider and write a Level 1 bundle.")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--reads-before", type=int, default=READS_BEFORE_ROTATION)
    parser.add_argument("--reads-after", type=int, default=READS_AFTER_ROTATION)
    parser.add_argument("--pause", type=float, default=PAUSE_SECONDS)
    args = parser.parse_args(argv[1:])
    out = build(Path(args.out), args.reads_before, args.reads_after, args.pause)
    print(out)
    print("private keys:", PRIVATE)
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    sys.exit(main(sys.argv))
