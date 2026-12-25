#!/usr/bin/env python3
"""Read-only store for one or more running watches.

Serves each record at the citation location, answers asOf from the
records on disk, and can keep the watches running on the declared cadence.

  python3 witness/serve.py
  python3 witness/serve.py --issuer https://accounts.google.com
  python3 witness/serve.py --all
  python3 witness/serve.py --no-watch

Then open http://127.0.0.1:8770

Test keys only. Production citations wait for v1.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "verifier"))

import asof  # noqa: E402
import cbor2  # noqa: E402
import verify  # noqa: E402
from common import now  # noqa: E402
from idp import ISSUER, serve as serve_idp  # noqa: E402
from runtime import (  # noqa: E402
    DEFAULT_OUT, DID_OUT, DID_PROFILE, DID_WEB, DIRECTORY, DIRECTORY_OUT,
    DIRECTORY_PROFILE, PREFIX, PROFILE, PUBLIC_DID_ORIGIN, PUBLIC_DIRECTORY_ORIGIN,
    PUBLIC_ISSUER, PUBLIC_OUT, Watch, is_local_issuer,
)

HOST = "127.0.0.1"
PORT = 8770
LOCK = threading.Lock()
WATCHES = {}
PRIMARY = None
IDP_SERVER = None


def decode_payload(raw):
    return json.loads(cbor2.loads(raw).value[2])


def load_records(bundle):
    records = []
    folder = bundle / "records"
    if not folder.is_dir():
        return records
    for path in sorted(folder.glob("*.cose")):
        raw = path.read_bytes()
        records.append({
            "path": path,
            "hash": verify.sha256_hash(raw),
            "payload": decode_payload(raw),
            "raw": raw,
        })
    return records


def load_watches(bundle):
    watches = {}
    folder = bundle / "watch"
    if not folder.is_dir():
        return watches
    for path in sorted(folder.glob("*.cose")):
        raw = path.read_bytes()
        watches[verify.sha256_hash(raw)] = decode_payload(raw)
    return watches


def load_checkpoints(bundle):
    found = []
    for path in sorted(bundle.glob("anchored-checkpoint-*.json")):
        data = json.loads(path.read_text())
        found.append({"size": data["checkpoint"]["size"], "anchors": data.get("anchors") or []})
    return found


def record_path(bundle, number):
    folder = bundle / "records"
    if not folder.is_dir():
        return None
    matches = sorted(folder.glob(number + "-*.cose"))
    return matches[0] if matches else None


def safe_file(bundle, relative):
    target = (bundle / relative).resolve()
    root = bundle.resolve()
    if root not in target.parents and target != root:
        return None
    if not target.is_file():
        return None
    return target


def profile_for(entry):
    bundle = Path(entry["bundle"])
    local_profile = bundle / "profile.json"
    if local_profile.exists():
        return json.loads(local_profile.read_text())
    if entry.get("adapter") == DID_WEB:
        path = DID_PROFILE
    elif entry.get("adapter") == DIRECTORY:
        path = DIRECTORY_PROFILE
    else:
        path = PROFILE
    return json.loads(path.read_text())


def asof_answer(entry, as_of, decision_class):
    bundle = Path(entry["bundle"])
    records = load_records(bundle)
    if not records:
        raise ValueError("no records yet")
    watches = load_watches(bundle)
    profile = profile_for(entry)
    profile_hash = verify.sha256_hash(verify.jcs(profile).encode())
    subject = records[0]["payload"]["subject"]
    return asof.recompute(
        records, watches, load_checkpoints(bundle), profile, as_of,
        decision_class, entry["prefix"], subject, profile_hash,
    )


def watch_status(name, entry):
    bundle = Path(entry["bundle"])
    records = load_records(bundle)
    watch = {}
    watch_path = bundle / "watch" / "idp.payload.json"
    if watch_path.exists():
        watch = json.loads(watch_path.read_text())
    latest = records[-1]["payload"]["recordedAt"] if records else None
    return {
        "name": name,
        "ready": bool(records),
        "running": entry.get("running", False),
        "cycles": entry.get("cycles", 0),
        "records": len(records),
        "subject": watch.get("subject"),
        "sourceUri": watch.get("sourceUri"),
        "declaredInterval": watch.get("declaredInterval"),
        "latestRecordedAt": latest,
        "prefix": entry["prefix"],
        "adapter": entry.get("adapter"),
        "now": now(),
    }


def watch_loop(name, watch, every):
    entry = WATCHES[name]
    entry["running"] = True
    try:
        while entry["running"]:
            try:
                with LOCK:
                    watch.observe_once()
                    watch.checkpoint()
                    entry["cycles"] += 1
                    entry["watch"] = watch
            except Exception as exc:
                sys.stderr.write("%s cycle failed: %s\n" % (name, exc))
            deadline = time.time() + every
            while entry["running"] and time.time() < deadline:
                time.sleep(0.2)
    finally:
        entry["running"] = False


def resolve_watch(path):
    if path.startswith("/w/"):
        rest = path[3:]
        name, _, tail = rest.partition("/")
        if name in WATCHES:
            return name, "/" + tail if tail else "/"
        return None, path
    return PRIMARY, path


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), format % args))

    def send_bytes(self, body, content_type, status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_json(self, payload, status=200):
        self.send_bytes(json.dumps(payload, indent=2).encode() + b"\n", "application/json", status)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)

        if path in ("/", "/index.html"):
            self.send_bytes((HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
            return

        if path == "/api/status":
            watches = [watch_status(name, WATCHES[name]) for name in WATCHES]
            primary = watch_status(PRIMARY, WATCHES[PRIMARY]) if PRIMARY in WATCHES else {}
            primary["watches"] = watches
            self.send_json(primary)
            return

        name, inner = resolve_watch(path)
        if name is None or name not in WATCHES:
            self.send_json({"error": "not found"}, 404)
            return
        entry = WATCHES[name]
        bundle = Path(entry["bundle"])
        prefix = entry["prefix"]

        if inner == "/api/status":
            self.send_json(watch_status(name, entry))
            return

        if inner == "/api/asof" or path == "/api/asof":
            query = parse_qs(parsed.query)
            as_of = (query.get("at") or [None])[0] or now()
            decision_class = (query.get("class") or ["high-consequence"])[0]
            chosen = (query.get("watch") or [name])[0]
            if chosen not in WATCHES:
                self.send_json({"error": "unknown watch"}, 400)
                return
            try:
                with LOCK:
                    answer = asof_answer(WATCHES[chosen], as_of, decision_class)
            except Exception as exc:
                self.send_json({"error": str(exc)}, 400)
                return
            self.send_json(answer)
            return

        if inner.startswith("/records/"):
            rec = inner[len("/records/"):].strip("/")
            if not rec or "/" in rec:
                self.send_json({"error": "not found"}, 404)
                return
            number = rec.split(".", 1)[0]
            cose = record_path(bundle, number)
            if cose is None:
                self.send_json({"error": "not found"}, 404)
                return
            if rec.endswith(".json") or rec.endswith(".payload.json"):
                payload_path = cose.with_suffix(".payload.json")
                if not payload_path.exists():
                    payload_path = Path(str(cose).replace(".cose", ".payload.json"))
                self.send_bytes(payload_path.read_bytes(), "application/json")
                return
            raw = cose.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/cose")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Record-Hash", verify.sha256_hash(raw))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)
            return

        relative = inner.lstrip("/")
        if relative in (
            "bundle.json", "witness-keys.json", "checkpoint.cose",
            "anchored-checkpoint.json", "asof-high-consequence.json",
            "asof-routine.json", "decision-high-consequence.json",
            "decision-routine.json", "profile.json",
        ) or relative.startswith(("raw/", "watch/", "trust/", "anchors/", "level2/")):
            target = safe_file(bundle, relative)
            if target is None:
                self.send_json({"error": "not found"}, 404)
                return
            content_type = "application/json" if target.suffix == ".json" else "application/octet-stream"
            self.send_bytes(target.read_bytes(), content_type)
            return

        self.send_json({"error": "not found"}, 404)

    def do_HEAD(self):
        self.do_GET()


def start_one(name, bundle, issuer, adapter, every, fresh, prefix, watch_enabled):
    WATCHES[name] = {
        "bundle": Path(bundle),
        "prefix": prefix,
        "adapter": adapter,
        "issuer": issuer,
        "watch": None,
        "cycles": 0,
        "running": False,
    }
    if not watch_enabled:
        if not (Path(bundle) / "bundle.json").exists() and not (Path(bundle) / "watch" / "idp.cose").exists():
            raise SystemExit("no bundle at %s" % bundle)
        return None
    local = is_local_issuer(issuer)
    watch = Watch(bundle, issuer, prefix, adapter)
    watch_path = Path(bundle) / "watch" / "idp.cose"
    if fresh or not watch_path.exists():
        watch.fresh()
    else:
        watch.resume()
        expected = issuer.rstrip("/")
        current = watch.issuer.rstrip("/")
        if current != expected and watch.subject.rstrip("/") != expected and not (local and watch.local):
            raise SystemExit("bundle subject is %s, not %s" % (watch.subject, issuer))
    WATCHES[name]["watch"] = watch
    thread = threading.Thread(target=watch_loop, args=(name, watch, every), daemon=True)
    thread.start()
    return thread


def main(argv):
    global PRIMARY, IDP_SERVER
    parser = argparse.ArgumentParser(description="Serve a watch bundle and answer asOf.")
    parser.add_argument("--out", default=None)
    parser.add_argument("--issuer", default=None)
    parser.add_argument("--every", type=float, default=60)
    parser.add_argument("--fresh", action="store_true")
    parser.add_argument("--no-watch", action="store_true", help="Serve the bundle already on disk.")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--prefix", default=None)
    parser.add_argument(
        "--adapter",
        default="auctaine-oidc-keys",
        choices=("auctaine-oidc-keys", "did-web", "http-message-signatures-directory"),
    )
    parser.add_argument("--all", action="store_true", help="Watch the public issuer, a public did:web document, a public directory, and the local provider.")
    args = parser.parse_args(argv[1:])
    threads = []
    base = "http://%s:%d" % (HOST, args.port)

    if args.all:
        PRIMARY = "google"
        configs = [
            ("google", PUBLIC_OUT, PUBLIC_ISSUER, "auctaine-oidc-keys", base + "/records/"),
            ("did", DID_OUT, PUBLIC_DID_ORIGIN, DID_WEB, base + "/w/did/records/"),
            ("directory", DIRECTORY_OUT, PUBLIC_DIRECTORY_ORIGIN, DIRECTORY, base + "/w/directory/records/"),
            ("local", DEFAULT_OUT, ISSUER, "auctaine-oidc-keys", base + "/w/local/records/"),
        ]
        if not args.no_watch:
            IDP_SERVER = serve_idp()
        for name, bundle, issuer, adapter, prefix in configs:
            thread = start_one(name, bundle, issuer, adapter, args.every, args.fresh, prefix, not args.no_watch)
            if thread:
                threads.append(thread)
            print("watching", name, issuer)
    else:
        issuer = (args.issuer or ISSUER).rstrip("/")
        adapter = args.adapter
        if args.out:
            bundle = Path(args.out)
        elif adapter == DID_WEB:
            bundle = DID_OUT
        elif adapter == DIRECTORY:
            bundle = DIRECTORY_OUT
        elif is_local_issuer(issuer):
            bundle = DEFAULT_OUT
        else:
            bundle = PUBLIC_OUT
        prefix = args.prefix or (base + "/records/")
        PRIMARY = "main"
        if not args.no_watch and is_local_issuer(issuer):
            IDP_SERVER = serve_idp()
        thread = start_one(PRIMARY, bundle, issuer, adapter, args.every, args.fresh, prefix, not args.no_watch)
        if thread:
            threads.append(thread)
            print("watching", issuer)

    server = ThreadingHTTPServer((HOST, args.port), Handler)

    def stop(signum, frame):
        for entry in WATCHES.values():
            entry["running"] = False
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    print("Store at http://%s:%d" % (HOST, args.port))
    if PRIMARY in WATCHES:
        print("Citations under %s" % WATCHES[PRIMARY]["prefix"])
    print("Test keys only. Production citations wait for v1. Ctrl-C stops.")
    try:
        server.serve_forever()
    finally:
        for entry in WATCHES.values():
            entry["running"] = False
        server.server_close()
        if IDP_SERVER is not None:
            IDP_SERVER.shutdown()
        for thread in threads:
            thread.join(timeout=8)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
