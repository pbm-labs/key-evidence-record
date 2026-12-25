"""A Level 1 watch that can start, resume, and keep appending records.

Test keys only. The local bundle is examples/witness-local/. A public
issuer writes examples/witness-public/. A did:web watch writes
examples/witness-did/.
"""

from __future__ import annotations

import json
import shutil
import ssl
import http.client
from pathlib import Path
from urllib.parse import urljoin, urlparse

import cbor2

from common import (
    ADAPTER, DID_ADAPTER, DIRECTORY_ADAPTER, OPERATOR, PRIVATE, REPO, WITNESS,
    b64, load_private, new_ed25519, now, sign_cose, verify, write,
)
from anchor import (
    FREETSA_ISSUER, copy_tsa_trust, countersign, ensure_cosigners,
    public_cosigners, stamp, stamp_freetsa,
)
from chain import anchor_checkpoint
from idp import CERT, ISSUER
from level2 import write_level2
import asof

DEFAULT_OUT = REPO / "examples" / "witness-local"
PUBLIC_OUT = REPO / "examples" / "witness-public"
DID_OUT = REPO / "examples" / "witness-did"
DIRECTORY_OUT = REPO / "examples" / "witness-directory"
PUBLIC_ISSUER = "https://accounts.google.com"
PUBLIC_DID_ORIGIN = "https://identity.account.gov.uk"
PUBLIC_DIRECTORY_ORIGIN = "https://http-message-signatures-example.research.cloudflare.com"
PROFILE = REPO / "examples" / "auctaine-sign-in-audit.json"
DID_PROFILE = REPO / "examples" / "did-web-observation.json"
DIRECTORY_PROFILE = REPO / "examples" / "directory-observation.json"
DEFAULT_BASE = "http://127.0.0.1:8770"
PREFIX = DEFAULT_BASE + "/records/"
OIDC = "auctaine-oidc-keys"
DID_WEB = "did-web"
DIRECTORY = "http-message-signatures-directory"


def is_local_issuer(issuer):
    host = urlparse(issuer).hostname
    return host in ("127.0.0.1", "localhost")


def record_id(name):
    return name.split("-", 1)[0]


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


def ssl_context(local):
    context = ssl.create_default_context()
    if local:
        context.load_verify_locations(CERT)
        context.check_hostname = False
    return context


def fetch(url, local=False):
    current = url
    fetched_at = now()
    leaf = None
    status = None
    body = b""
    context = ssl_context(local)
    for _ in range(5):
        parsed = urlparse(current)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        conn = http.client.HTTPSConnection(
            parsed.hostname, parsed.port or 443, context=context, timeout=20,
        )
        try:
            conn.request(
                "GET", path,
                headers={
                    "Accept": "application/json, application/did+json, application/http-message-signatures-directory+json, */*",
                    "Host": parsed.hostname,
                },
            )
            if conn.sock is not None:
                leaf = conn.sock.getpeercert(binary_form=True)
            response = conn.getresponse()
            status = response.status
            body = response.read()
            location = response.getheader("Location")
            headers = {key.lower(): value for key, value in response.getheaders()}
        finally:
            conn.close()
        if status in (301, 302, 303, 307, 308) and location:
            location = urljoin(current, location)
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
            "headers": headers,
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


def did_fingerprints_of(body):
    doc = json.loads(body)
    prints = []
    methods = []
    for field in ("verificationMethod", "assertionMethod", "authentication"):
        for item in doc.get(field) or []:
            if isinstance(item, dict):
                methods.append(item)
    for method in methods:
        key = method.get("publicKeyJwk")
        if not isinstance(key, dict):
            continue
        value = verify.thumbprint(key)
        if value and value not in prints:
            prints.append(value)
    return prints


def did_web_parts(origin):
    parsed = urlparse(origin if "://" in origin else "https://" + origin)
    host = parsed.hostname
    port = parsed.port
    if port:
        ident = "did:web:%s%%3A%d" % (host, port)
        source = "https://%s:%d/.well-known/did.json" % (host, port)
    else:
        ident = "did:web:" + host
        source = "https://%s/.well-known/did.json" % host
    return ident, source, parsed.geturl().rstrip("/") if parsed.scheme else origin.rstrip("/")


def decode_payload(raw):
    return json.loads(cbor2.loads(raw).value[2])


class Watch:
    def __init__(self, out, issuer=None, prefix=None, adapter=None):
        self.out = Path(out)
        self.adapter_name = adapter or OIDC
        self.issuer = (issuer or ISSUER).rstrip("/")
        self.local = is_local_issuer(self.issuer)
        self.prefix = prefix or PREFIX
        if not self.prefix.endswith("/"):
            self.prefix += "/"
        self.stored, self.private = load_or_create_keys()
        self.cosigner_store, self.cosigner_keys = ensure_cosigners()
        self.records = []
        self.seen = []
        self.prev = None
        self.read_index = 0
        self.checkpoint_index = 0
        self.watch = None
        self.watch_hash = None
        self.source = None
        self.subject = None
        self.profile_path = self._profile_path()
        self.adapter = self._adapter()

    def _profile_path(self):
        if self.adapter_name == DID_WEB:
            return DID_PROFILE
        if self.adapter_name == DIRECTORY:
            return DIRECTORY_PROFILE
        return PROFILE

    def _adapter(self):
        if self.adapter_name == DID_WEB:
            return DID_ADAPTER
        if self.adapter_name == DIRECTORY:
            return DIRECTORY_ADAPTER
        return ADAPTER

    def raw_name(self):
        if self.adapter_name == DID_WEB:
            return "did-%03d.json"
        if self.adapter_name == DIRECTORY:
            return "directory-%03d.json"
        return "jwks-%03d.json"

    def fresh(self):
        if self.out.exists():
            shutil.rmtree(self.out)
        self.out.mkdir(parents=True)
        if self.adapter_name == DID_WEB:
            self.subject, self.source, origin = did_web_parts(self.issuer)
            self.issuer = origin
            self.local = is_local_issuer(self.source)
        elif self.adapter_name == DIRECTORY:
            origin = self.issuer if "://" in self.issuer else "https://" + self.issuer
            self.issuer = origin.rstrip("/")
            self.subject = self.issuer
            self.source = self.issuer + "/.well-known/http-message-signatures-directory"
            self.local = is_local_issuer(self.issuer)
        else:
            discovery = fetch(self.issuer + "/.well-known/openid-configuration", self.local)
            write(self.out / "raw" / "discovery.json", discovery["body"])
            doc = json.loads(discovery["body"])
            self.source = doc["jwks_uri"]
            self.subject = doc["issuer"]
            self.issuer = self.subject.rstrip("/")
            self.local = is_local_issuer(self.issuer)
        self.watch = {
            "version": "0.2",
            "sourceUri": self.source,
            "subject": self.subject,
            "declaredInterval": "PT1M",
            "startedAt": now(),
        }
        watch_raw = sign_cose(self.private["local-rec-1"], "local-rec-1", self.watch, self.subject)
        self.watch_hash = verify.sha256_hash(watch_raw)
        write(self.out / "watch" / "idp.cose", watch_raw)
        write(self.out / "watch" / "idp.payload.json", self.watch)
        write(self.out / "watch" / "adapter.json", {"name": self.adapter_name})
        write(self.out / "witness-keys.json", public_key_set(self.stored))
        write(self.out / "trust" / "cosigners.json", public_cosigners(self.cosigner_store))
        copy_tsa_trust(self.out / "trust")
        profile = json.loads(self.profile_path.read_text())
        write(self.out / "profile.json", profile)
        self.write_readme()

    def resume(self):
        if not (self.out / "watch" / "idp.cose").exists():
            self.fresh()
            return
        watch_raw = (self.out / "watch" / "idp.cose").read_bytes()
        self.watch = decode_payload(watch_raw)
        self.watch_hash = verify.sha256_hash(watch_raw)
        self.source = self.watch["sourceUri"]
        self.subject = self.watch["subject"]
        adapter_path = self.out / "watch" / "adapter.json"
        if adapter_path.exists():
            self.adapter_name = json.loads(adapter_path.read_text()).get("name") or self.adapter_name
        elif str(self.source).endswith("/did.json") or str(self.subject).startswith("did:"):
            self.adapter_name = DID_WEB
        elif str(self.source).endswith("/http-message-signatures-directory"):
            self.adapter_name = DIRECTORY
        self.adapter = self._adapter()
        self.profile_path = self._profile_path()
        if self.adapter_name in (DID_WEB, DIRECTORY):
            self.issuer = self.source.split("/.well-known/")[0]
        else:
            self.issuer = self.subject.rstrip("/")
        self.local = is_local_issuer(self.issuer) or is_local_issuer(self.source)
        for path in sorted((self.out / "records").glob("*.cose")):
            raw = path.read_bytes()
            payload = decode_payload(raw)
            digest = verify.sha256_hash(raw)
            self.records.append({"path": path, "hash": digest, "payload": payload, "raw": raw})
            fingerprint = payload.get("keyFingerprint")
            if fingerprint and fingerprint not in self.seen:
                self.seen.append(fingerprint)
        if self.records:
            self.prev = self.records[-1]["hash"]
        raw_dir = self.out / "raw"
        if raw_dir.is_dir():
            if self.adapter_name == DID_WEB:
                pattern = "did-*.json"
            elif self.adapter_name == DIRECTORY:
                pattern = "directory-*.json"
            else:
                pattern = "jwks-*.json"
            self.read_index = len(list(raw_dir.glob(pattern)))
        self.checkpoint_index = self.latest_checkpoint_index()
        copy_tsa_trust(self.out / "trust")
        if not (self.out / "profile.json").exists():
            write(self.out / "profile.json", json.loads(self.profile_path.read_text()))
        if (self.out / "bundle.json").exists():
            self.write_manifest()

    def latest_checkpoint_index(self):
        found = 0
        for path in self.out.glob("anchored-checkpoint-*.json"):
            found = max(found, int(path.stem.rsplit("-", 1)[-1]))
        anchors = self.out / "anchors"
        if anchors.is_dir():
            for path in anchors.glob("record-timestamp-*.tsr"):
                found = max(found, int(path.stem.rsplit("-", 1)[-1]))
            for path in anchors.glob("checkpoint-*-tsa-token.tsr"):
                found = max(found, int(path.name.split("-")[1]))
            for path in anchors.glob("checkpoint-*-countersign.cbor"):
                found = max(found, int(path.name.split("-")[1]))
        return found

    def add_record(self, payload, kind):
        payload = dict(payload)
        payload["prev"] = self.prev
        raw = sign_cose(self.private["local-rec-1"], "local-rec-1", payload, self.subject)
        digest = verify.sha256_hash(raw)
        name = "%03d-%s" % (len(self.records) + 1, kind)
        path = self.out / "records" / (name + ".cose")
        write(path, raw)
        write(self.out / "records" / (name + ".payload.json"), payload)
        item = {"path": path, "hash": digest, "payload": payload, "raw": raw}
        self.records.append(item)
        self.prev = digest
        return item

    def fingerprints(self, body):
        if self.adapter_name == DID_WEB:
            return did_fingerprints_of(body)
        return fingerprints_of(body)

    def directory_signature(self, headers):
        if self.adapter_name != DIRECTORY or not headers:
            return None
        signature = headers.get("signature")
        signature_input = headers.get("signature-input")
        if not signature or not signature_input:
            return None
        created = None
        expires = None
        for part in signature_input.split(";"):
            item = part.strip()
            if item.startswith("created="):
                created = int(item.split("=", 1)[1])
            elif item.startswith("expires="):
                expires = int(item.split("=", 1)[1])
        if created is None or expires is None:
            return None
        from datetime import datetime, timezone
        def rfc3339(stamp):
            return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {
            "created": rfc3339(created),
            "expires": rfc3339(expires),
            "signatureHash": verify.sha256_hash((signature + "\n" + signature_input).encode()),
        }

    def observe_once(self):
        self.read_index += 1
        try:
            fetched = fetch(self.source, self.local)
        except (OSError, ValueError) as exc:
            recorded = now()
            self.add_record({
                "version": "0.2",
                "type": "observation",
                "subject": self.subject,
                "recordedAt": recorded,
                "sourceUri": self.source,
                "fetchedAt": recorded,
                "status": "unavailable",
                "reason": "other",
                "reasonDetail": str(exc) or exc.__class__.__name__,
                "watchDeclarationHash": self.watch_hash,
                "adapter": self.adapter,
            }, "unavailable")
            return
        write(self.out / "raw" / (self.raw_name() % self.read_index), fetched["body"])
        if fetched.get("leaf"):
            write(self.out / "raw" / ("tls-leaf-%03d.der" % self.read_index), fetched["leaf"])
        document_hash = verify.sha256_hash(fetched["body"])
        tls_hash = verify.sha256_hash(fetched["leaf"]) if fetched.get("leaf") else None
        present = []
        if fetched["httpStatus"] == 200:
            try:
                present = self.fingerprints(fetched["body"])
            except ValueError:
                present = []
        recorded = now()
        if fetched["httpStatus"] != 200 or not present:
            payload = {
                "version": "0.2",
                "type": "observation",
                "subject": self.subject,
                "recordedAt": recorded,
                "sourceUri": self.source,
                "fetchedAt": fetched["fetchedAt"],
                "status": "unavailable",
                "reason": "http-error" if fetched["httpStatus"] != 200 else "other",
                "watchDeclarationHash": self.watch_hash,
                "adapter": self.adapter,
                "finalUri": fetched["finalUri"],
                "httpStatus": fetched["httpStatus"],
            }
            if tls_hash:
                payload["tlsCertFingerprint"] = tls_hash
            self.add_record(payload, "unavailable")
            return
        for fingerprint in present:
            if fingerprint not in self.seen:
                self.seen.append(fingerprint)
        for fingerprint in list(self.seen):
            status = "present" if fingerprint in present else "absent"
            payload = {
                "version": "0.2",
                "type": "observation",
                "subject": self.subject,
                "recordedAt": recorded,
                "sourceUri": self.source,
                "fetchedAt": fetched["fetchedAt"],
                "status": status,
                "keyFingerprint": fingerprint,
                "keyFingerprintKind": "jwk-thumbprint",
                "documentHash": document_hash,
                "watchDeclarationHash": self.watch_hash,
                "adapter": self.adapter,
                "finalUri": fetched["finalUri"],
                "httpStatus": fetched["httpStatus"],
            }
            if tls_hash:
                payload["tlsCertFingerprint"] = tls_hash
            directory_sig = self.directory_signature(fetched.get("headers") or {})
            if directory_sig:
                payload["directoryResponseSignature"] = directory_sig
            self.add_record(payload, status)

    def checkpoint(self):
        if not self.records:
            return
        last_observation = None
        for item in reversed(self.records):
            if item["payload"].get("type") == "observation" and item["payload"].get("status") == "present":
                last_observation = item
                break
        if last_observation is None:
            last_observation = self.records[-1]
        self.checkpoint_index = self.latest_checkpoint_index() + 1
        token_name = "record-timestamp-%d.tsr" % self.checkpoint_index
        token_path = self.out / "anchors" / token_name
        token_path.parent.mkdir(parents=True, exist_ok=True)
        if token_path.exists():
            raise RuntimeError("refusing to overwrite " + token_name)
        token, tsa_issuer = stamp(last_observation["raw"], token_path)
        stamped_at = now()
        self.add_record({
            "version": "0.2",
            "type": "timestamp",
            "subject": self.subject,
            "recordedAt": stamped_at,
            "timestampType": "timestamp-authority",
            "issuer": tsa_issuer,
            "timestampedAt": stamped_at,
            "timestampedHash": last_observation["hash"],
            "receiptHash": verify.sha256_hash(token),
        }, "timestamp")
        checkpoint = {
            "witness": WITNESS,
            "head": self.records[-1]["hash"],
            "size": len(self.records),
            "issuedAt": now(),
        }
        checkpoint_raw = sign_cose(self.private["local-log-1"], "local-log-1", checkpoint, self.subject)
        write(self.out / ("checkpoint-%d.cose" % self.checkpoint_index), checkpoint_raw)
        write(self.out / ("checkpoint-%d.payload.json" % self.checkpoint_index), checkpoint)
        checkpoint_hash = verify.sha256_hash(checkpoint_raw)
        countersign_bytes = countersign(checkpoint_hash, self.cosigner_keys)
        countersign_name = "checkpoint-%d-countersign.cbor" % self.checkpoint_index
        write(self.out / "anchors" / countersign_name, countersign_bytes)
        tsa_name = "checkpoint-%d-tsa-token.tsr" % self.checkpoint_index
        checkpoint_token, checkpoint_issuer = stamp(checkpoint_raw, self.out / "anchors" / tsa_name)
        anchored_at = now()
        anchors = [
            {
                "type": "tsa-token",
                "issuer": checkpoint_issuer,
                "anchoredAt": anchored_at,
                "anchoredHash": checkpoint_hash,
                "proofHash": verify.sha256_hash(checkpoint_token),
            },
            {
                "type": "countersign-set",
                "issuer": "cosigner-1, cosigner-2 of 3 (TEST)",
                "anchoredAt": anchored_at,
                "anchoredHash": checkpoint_hash,
                "proofHash": verify.sha256_hash(countersign_bytes),
            },
        ]
        freetsa_name = "checkpoint-%d-freetsa.tsr" % self.checkpoint_index
        try:
            freetsa_token = stamp_freetsa(checkpoint_raw, self.out / "anchors" / freetsa_name)
            anchors.append({
                "type": "tsa-token",
                "issuer": FREETSA_ISSUER,
                "anchoredAt": now(),
                "anchoredHash": checkpoint_hash,
                "proofHash": verify.sha256_hash(freetsa_token),
            })
        except Exception:
            pass
        evm_name = "checkpoint-%d-evm-receipt-proof.cbor" % self.checkpoint_index
        try:
            evm_bytes, evm_issuer = anchor_checkpoint(
                checkpoint_hash, self.out / "anchors" / evm_name, self.out / "trust",
            )
            anchors.append({
                "type": "evm-receipt-proof",
                "issuer": evm_issuer,
                "anchoredAt": now(),
                "anchoredHash": checkpoint_hash,
                "proofHash": verify.sha256_hash(evm_bytes),
            })
        except Exception:
            pass
        anchored = {
            "checkpointCose": b64(checkpoint_raw),
            "checkpointHash": checkpoint_hash,
            "checkpoint": checkpoint,
            "anchors": anchors,
        }
        write(self.out / ("anchored-checkpoint-%d.json" % self.checkpoint_index), anchored)
        write(self.out / "checkpoint.cose", checkpoint_raw)
        write(self.out / "checkpoint.payload.json", checkpoint)
        write(self.out / "anchored-checkpoint.json", anchored)
        write_level2(self.out, self.records, self.private["local-log-1"])
        self.write_answers()
        self.write_manifest()

    def checkpoint_summaries(self):
        found = []
        for path in sorted(self.out.glob("anchored-checkpoint-*.json")):
            data = json.loads(path.read_text())
            found.append({"size": data["checkpoint"]["size"], "anchors": data["anchors"]})
        return found

    def write_answers(self):
        profile = json.loads(self.profile_path.read_text())
        profile_hash = verify.sha256_hash(verify.jcs(profile).encode())
        watches = {self.watch_hash: self.watch}
        decided = self.records[-1]["payload"]["recordedAt"]
        cited = None
        for item in reversed(self.records):
            if item["payload"].get("type") == "observation" and item["payload"].get("keyFingerprint"):
                cited = item
                break
        if cited is None:
            cited = self.records[-1]
        for name, decision_class in (
            ("asof-high-consequence.json", "high-consequence"),
            ("asof-routine.json", "routine"),
        ):
            answer = asof.recompute(
                self.records, watches, self.checkpoint_summaries(), profile, decided,
                decision_class, self.prefix, self.subject, profile_hash,
            )
            write(self.out / name, answer)
        for name, decision_class in (
            ("decision-high-consequence.json", "high-consequence"),
            ("decision-routine.json", "routine"),
        ):
            write(self.out / name, {
                "_note": "A relying party's citation of the record it relied on.",
                "decisionId": "local-" + decision_class,
                "decidedAt": decided,
                "subject": self.subject,
                "decisionClass": decision_class,
                "keyFingerprint": cited["payload"].get("keyFingerprint"),
                "evidence": {
                    "citation": {
                        "recordHash": cited["hash"],
                        "location": self.prefix + record_id(cited["path"].name),
                    },
                    "profile": profile["name"],
                    "profileHash": profile_hash,
                },
            })

    def write_readme(self):
        if self.adapter_name == DIRECTORY:
            produced = "`python3 witness/watch.py --adapter http-message-signatures-directory --issuer %s`" % self.issuer
            source = (
                "The witness reads the HTTP Message Signatures directory at `%s`. "
                "`sourceUri` is that directory."
                % self.source
            )
            verify_path = self.out.relative_to(REPO) if REPO in self.out.parents or self.out == REPO else self.out
        elif self.adapter_name == DID_WEB:
            produced = "`python3 witness/watch.py --adapter did-web --issuer %s`" % self.issuer
            source = (
                "The witness reads the did:web document at `%s`. `sourceUri` is that "
                "document, and `subject` is `%s`."
                % (self.source, self.subject)
            )
            verify_path = self.out.relative_to(REPO) if REPO in self.out.parents or self.out == REPO else self.out
        elif self.local:
            produced = "`python3 witness/observe.py` or `python3 witness/watch.py`"
            source = (
                "The witness reads a local example identity provider the way the "
                "Auctaine sign-in audit profile asks: discovery document, then the "
                "`jwks_uri`, with `finalUri` after the redirect."
            )
            verify_path = "examples/witness-local"
        else:
            produced = "`python3 witness/watch.py --issuer %s`" % self.issuer
            source = (
                "The witness reads `%s` the way the Auctaine sign-in audit profile "
                "asks: discovery document, then the `jwks_uri` it names. `sourceUri` "
                "is that `jwks_uri`, and `finalUri` is where the request ended."
                % self.issuer
            )
            verify_path = "examples/witness-public"
        write(self.out / "README.md", (
            "# Witness bundle\n\n"
            "TEST KEYS ONLY. Produced by %s.\n\n"
            "%s The watch is `PT1M`. A later run of `watch.py` resumes this chain "
            "instead of starting over. Each checkpoint carries a TSA token "
            "and a countersign set of 2 of 3. After each checkpoint the watch "
            "writes Level 2 inclusion receipts.\n\n"
            "```sh\npython3 verifier/verify.py %s\n```\n"
            % (produced, source, verify_path)
        ))

    def write_manifest(self):
        files = []
        for path in sorted(self.out.rglob("*")):
            if not path.is_file() or path.name == "bundle.json":
                continue
            relative = path.relative_to(self.out).as_posix()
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
            elif relative.startswith("level2/"):
                role = "level 2 receipt or checkpoint"
            files.append({
                "path": relative,
                "role": role,
                "sha256": verify.sha256_hash(path.read_bytes()),
            })
        checkpoints = [
            path.name for path in sorted(self.out.glob("anchored-checkpoint-*.json"))
        ]
        if (self.out / "profile.json").exists():
            profile_rel = "profile.json"
        elif self.adapter_name == DID_WEB:
            profile_rel = "../did-web-observation.json"
        elif self.adapter_name == DIRECTORY:
            profile_rel = "../directory-observation.json"
        else:
            profile_rel = "../auctaine-sign-in-audit.json"
        write(self.out / "bundle.json", {
            "_note": "Non-normative bundle layout for the local witness. Locations under %sNNN map to records/NNN-*.cose." % self.prefix,
            "witnessKeySet": "witness-keys.json",
            "profile": profile_rel,
            "checkpoints": checkpoints,
            "files": files,
        })
