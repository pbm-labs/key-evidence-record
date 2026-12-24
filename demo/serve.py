#!/usr/bin/env python3
"""Local demo for the Auctaine sign-in audit vectors.

  python3 demo/serve.py

Then open http://127.0.0.1:8765

The page reads the stored answers. The buttons run verifier/verify.py on the
real bundle, and on a temporary copy with one byte of a record changed.
Test keys only. Nothing here is a service.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DEMO = Path(__file__).resolve().parent
VECTORS = REPO / "examples" / "auctaine-vectors"
LOCAL = REPO / "examples" / "witness-local"
PUBLIC = REPO / "examples" / "witness-public"
VERIFY = REPO / "verifier" / "verify.py"
HOST = "127.0.0.1"
PORT = 8765


def run_verify(bundle):
    result = subprocess.run(
        [sys.executable, str(VERIFY), str(bundle)],
        capture_output=True,
        text=True,
    )
    return {
        "ok": result.returncode == 0,
        "output": (result.stdout + result.stderr).strip(),
    }


def tampered_verify():
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "auctaine-vectors"
        shutil.copytree(VECTORS, copy)
        shutil.copy(REPO / "examples" / "auctaine-sign-in-audit.json", Path(tmp) / "auctaine-sign-in-audit.json")
        record = copy / "records" / "04-present-1459.cose"
        data = bytearray(record.read_bytes())
        data[-1] ^= 0x01
        record.write_bytes(data)
        report = run_verify(copy)
        report["changed"] = "records/04-present-1459.cose, last byte"
        return report


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), format % args))

    def send_json(self, payload, status=200):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path, content_type):
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self.send_file(DEMO / "index.html", "text/html; charset=utf-8")
            return
        if self.path == "/api/case":
            self.send_json({
                "high": json.loads((VECTORS / "asof-high-consequence.json").read_text()),
                "routine": json.loads((VECTORS / "asof-routine.json").read_text()),
                "decisionHigh": json.loads((VECTORS / "decision-high-consequence.json").read_text()),
                "decisionRoutine": json.loads((VECTORS / "decision-routine.json").read_text()),
                "record": json.loads((VECTORS / "records" / "04-present-1459.payload.json").read_text()),
            })
            return
        if self.path == "/api/verify":
            self.send_json(run_verify(VECTORS))
            return
        if self.path == "/api/tamper":
            self.send_json(tampered_verify())
            return
        if self.path == "/api/local":
            if not (LOCAL / "asof-high-consequence.json").exists():
                self.send_json({"ready": False})
                return
            high = json.loads((LOCAL / "asof-high-consequence.json").read_text())
            routine = json.loads((LOCAL / "asof-routine.json").read_text())
            self.send_json({
                "ready": True,
                "high": high,
                "routine": routine,
                "decisionHigh": json.loads((LOCAL / "decision-high-consequence.json").read_text()),
                "decisionRoutine": json.loads((LOCAL / "decision-routine.json").read_text()),
            })
            return
        if self.path == "/api/local-verify":
            if not (LOCAL / "bundle.json").exists():
                self.send_json({"ok": False, "output": "Run python3 witness/observe.py or python3 witness/watch.py first."})
                return
            self.send_json(run_verify(LOCAL))
            return
        if self.path == "/api/public":
            if not (PUBLIC / "asof-high-consequence.json").exists():
                self.send_json({"ready": False})
                return
            high = json.loads((PUBLIC / "asof-high-consequence.json").read_text())
            watch = json.loads((PUBLIC / "watch" / "idp.payload.json").read_text())
            present = None
            for path in sorted((PUBLIC / "records").glob("*-present.payload.json")):
                present = json.loads(path.read_text())
            self.send_json({
                "ready": True,
                "high": high,
                "watch": watch,
                "record": present,
                "decisionHigh": json.loads((PUBLIC / "decision-high-consequence.json").read_text()),
            })
            return
        if self.path == "/api/public-verify":
            if not (PUBLIC / "bundle.json").exists():
                self.send_json({"ok": False, "output": "Run python3 witness/watch.py --issuer https://accounts.google.com first."})
                return
            self.send_json(run_verify(PUBLIC))
            return
        self.send_json({"error": "not found"}, 404)


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("Demo at http://%s:%d" % (HOST, PORT))
    print("Test keys only. Ctrl-C stops the server.")
    server.serve_forever()


if __name__ == "__main__":
    main()
