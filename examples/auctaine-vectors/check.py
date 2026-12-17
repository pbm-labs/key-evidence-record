#!/usr/bin/env python3
"""Offline checks for the Auctaine profile vectors.

Run from this directory: python3 check.py
Requires cbor2, jsonschema, and cryptography. OpenSSL verifies the time-stamp tokens.
"""

import base64
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

import cbor2
import jsonschema
from cryptography.hazmat.primitives.asymmetric import ed25519

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PROFILE_HASH = "sha256:rNelvzmc--os8GG9wOnD29QJ5g5s_n3TSQ-z68fpMTE"
CHECKS = 0


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text):
    return base64.urlsafe_b64decode(text + "=" * ((4 - len(text) % 4) % 4))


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


def sha256_hash(data):
    return "sha256:" + b64(hashlib.sha256(data).digest())


def ok(condition, message):
    global CHECKS
    if not condition:
        print("fail:", message)
        sys.exit(1)
    CHECKS += 1


def load(path):
    return json.loads((HERE / path).read_text())


def parse_time(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def duration(seconds):
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    text = "PT"
    if hours:
        text += f"{hours}H"
    if minutes:
        text += f"{minutes}M"
    if secs or text == "PT":
        text += f"{secs}S"
    return text


def main():
    schema = json.loads((REPO / "schema" / "ker-v0.2.schema.json").read_text())
    profile_schema = json.loads((REPO / "schema" / "profile-v0.2.schema.json").read_text())
    profile = json.loads((HERE / ".." / "auctaine-sign-in-audit.json").read_text())
    validator = jsonschema.Draft202012Validator
    validator(profile_schema).validate(profile)
    ok(sha256_hash(jcs(profile).encode()) == PROFILE_HASH, "profileHash")
    names = [item["name"] for item in profile["decisionClasses"]]
    ok(names == ["routine", "high-consequence"], "class names")
    ok(len(names) == len(set(names)), "unique class names")
    ok(profile["maxDeclaredInterval"] == "PT5M", "max interval")
    ok(profile["sourceFormats"][0]["adapters"] == ["auctaine-oidc-keys"], "adapter")

    def check_ref(obj, ref):
        validator({"$defs": schema["$defs"], "$ref": ref}).validate(obj)

    keys = {}
    for entry in load("witness-keys.json")["keys"] + load("trust/cosigners.json")["cosigners"]:
        keys[entry["kid"]] = b64d(entry["x"])

    def verify(raw):
        tag = cbor2.loads(raw)
        protected, unprotected, payload, signature = tag.value
        header = cbor2.loads(protected)
        signed = cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)
        ed25519.Ed25519PublicKey.from_public_bytes(keys[header[4].decode()]).verify(signature, signed)
        ok(cbor2.dumps(tag, canonical=True) == raw, "canonical COSE")
        ok(unprotected == {}, "empty unprotected header")
        return payload

    watch_raw = (HERE / "watch" / "idp.cose").read_bytes()
    watch = json.loads(verify(watch_raw))
    check_ref(watch, "#/$defs/watchDeclaration")
    watch_hash = sha256_hash(watch_raw)
    ok(watch["declaredInterval"] == "PT5M", "watch interval")
    ok("tolerance" not in watch, "default tolerance")

    jwks = (HERE / "raw" / "jwks.json").read_bytes()
    document_hash = sha256_hash(jwks)
    discovery = (HERE / "raw" / "discovery.json").read_bytes()
    jwks_uri = json.loads(discovery)["jwks_uri"]
    ok(sha256_hash(discovery) != document_hash, "discovery is not the hashed body")
    ok(watch["sourceUri"] == jwks_uri, "watch matches the discovery jwks_uri")
    jwk = json.loads(jwks)["keys"][0]
    thumb = sha256_hash(jcs({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}).encode())
    tls = {
        "01": sha256_hash((HERE / "raw" / "tls-leaf-1.der").read_bytes()),
        "02": sha256_hash((HERE / "raw" / "tls-leaf-2.der").read_bytes()),
    }
    ok(tls["01"] != tls["02"], "cdn leaves differ")

    prev = None
    payloads = []
    for path in sorted((HERE / "records").glob("*.cose")):
        payload = json.loads(verify(path.read_bytes()))
        validator(schema).validate(payload)
        readable = json.loads(path.with_suffix(".payload.json").read_text())
        ok(readable == payload, path.name + " readable copy")
        ok(payload["prev"] == prev, path.name + " chain")
        prev = sha256_hash(path.read_bytes())
        payloads.append(payload)
        if payload["type"] == "observation":
            ok(payload["adapter"]["name"] == "auctaine-oidc-keys", "adapter name")
            ok(payload["status"] == "present", "present")
            ok(payload["subject"] == "https://idp.example.com", "https origin")
            ok(payload["sourceUri"] == jwks_uri, "source is the jwks_uri")
            ok(payload["finalUri"] == "https://cdn.idp.example.com/oauth2/v1/keys", "finalUri is the CDN")
            ok(payload["httpStatus"] == 200, "httpStatus")
            ok(payload["watchDeclarationHash"] == watch_hash, "watch hash")
            ok(payload["documentHash"] == document_hash, "documentHash")
            ok(payload["keyFingerprint"] == thumb, "key fingerprint")
            number = path.name[:2]
            expected_tls = tls["01"] if number == "01" else tls["02"]
            ok(payload["tlsCertFingerprint"] == expected_tls, "tls leaf")
    ok(len(payloads) == 5, "five records")
    ok(payloads[-1]["type"] == "timestamp", "timestamp fact")
    ok(all(item["type"] != "rotation" for item in payloads), "no rotation")
    ok(payloads[-1]["timestampedHash"] == sha256_hash((HERE / "records" / "04-present-1459.cose").read_bytes()), "timestamped record")

    checkpoint_raw = (HERE / "checkpoint.cose").read_bytes()
    checkpoint = json.loads(verify(checkpoint_raw))
    check_ref(checkpoint, "#/$defs/checkpoint")
    checkpoint_hash = sha256_hash(checkpoint_raw)
    ok(checkpoint["head"] == sha256_hash((HERE / "records" / "05-timestamp.cose").read_bytes()), "checkpoint head")
    ok(checkpoint["size"] == 5, "checkpoint size")

    anchored = load("anchored-checkpoint.json")
    check_ref(anchored, "#/$defs/anchoredCheckpoint")
    ok(anchored["checkpointHash"] == checkpoint_hash, "anchored hash")
    ok([item["type"] for item in anchored["anchors"]] == ["tsa-token", "countersign-set"], "anchor types")
    countersign = (HERE / "anchors" / "checkpoint-countersign.cbor").read_bytes()
    ok(anchored["anchors"][1]["proofHash"] == sha256_hash(countersign), "countersign hash")
    signed = []
    for item in cbor2.loads(countersign):
        header = cbor2.loads(cbor2.loads(item).value[0])
        signed.append(header[4].decode())
        ok(verify(item) == checkpoint_hash.encode(), "countersign covers checkpoint")
    ok(signed == ["cosigner-1", "cosigner-2"], "two of three")

    for token, target in (
        ("record-04-tsa-token.tsr", "records/04-present-1459.cose"),
        ("checkpoint-tsa-token.tsr", "checkpoint.cose"),
    ):
        digest = hashlib.sha256((HERE / target).read_bytes()).hexdigest()
        result = subprocess.run(
            [
                "openssl", "ts", "-verify", "-digest", digest,
                "-in", str(HERE / "anchors" / token),
                "-CAfile", str(HERE / "trust" / "tsa-root.pem"),
                "-untrusted", str(HERE / "trust" / "tsa.pem"),
            ],
            capture_output=True, text=True,
        )
        ok(result.returncode == 0 and "Verification: OK" in result.stdout, token)

    def answer_ok(path, as_of, age, limit, at_decision):
        answer = load(path)
        check_ref(answer, "#/$defs/asOfAnswer")
        ok(answer["asOf"] == as_of, path + " time")
        ok(answer["evaluation"]["profileHash"] == PROFILE_HASH, path + " profile")
        pair = answer["pairs"][0]
        ok(pair["declaredInterval"] == "PT5M" and pair["tolerance"] == "PT30S", path + " watch")
        ok(pair["gaps"] == [] and pair["missedChecks"] == [] and pair["rotations"] == [], path + " clean")
        grade = answer["evaluation"]["pairs"][0]
        ok(grade["observationAge"] == age, path + " age")
        ok(grade["maxAgeInForce"] == limit, path + " limit")
        ok(grade["time"] == "anchored" and grade["authorization"] == "none", path + " grades")
        ok(grade["observationAtDecision"] == at_decision, path + " window")
        fetched = [item["fetchedAt"] for item in payloads if item["type"] == "observation"]
        last = max(parse_time(item) for item in fetched if parse_time(item) <= parse_time(as_of))
        ok(duration((parse_time(as_of) - last).total_seconds()) == age, path + " age math")

    answer_ok("asof-high-consequence.json", "2026-12-16T15:00:00Z", "PT40S", "PT1M", "met")
    answer_ok("asof-routine.json", "2026-12-16T15:04:00Z", "PT4M40S", "PT10M", "not-required")
    high = load("asof-high-consequence.json")["evaluation"]["pairs"][0]
    record4 = sha256_hash((HERE / "records" / "04-present-1459.cose").read_bytes())
    ok(high["observationAtDecisionRecord"]["recordHash"] == record4, "cited record")
    late = parse_time("2026-12-16T14:59:20Z")
    ok(late < parse_time("2026-12-16T15:04:00Z") - timedelta(minutes=1), "routine is outside the one-minute window")

    bundle = load("bundle.json")
    ok(bundle["profile"] == "../auctaine-sign-in-audit.json", "bundle profile")
    for item in bundle["files"]:
        ok(sha256_hash((HERE / item["path"]).read_bytes()) == item["sha256"], item["path"])

    print(f"ok: {CHECKS} checks")


if __name__ == "__main__":
    main()
