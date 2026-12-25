"""Local example identity provider for the Auctaine-shaped witness.

TEST KEYS ONLY. Serves a discovery document and a JWKS over HTTPS, with a
redirect so finalUri differs from sourceUri. The published key can be
replaced between reads.
"""

from __future__ import annotations

import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from common import PRIVATE, b64, write

HOST = "127.0.0.1"
PORT = 8743
ISSUER = "https://127.0.0.1:8743"
JWKS_URI = ISSUER + "/oauth2/v1/keys"
CDN_PATH = "/cdn/oauth2/v1/keys"
STATE = PRIVATE / "idp-state.json"
CERT = PRIVATE / "idp-cert.pem"
KEY = PRIVATE / "idp-tls-key.pem"


def _b64_coord(value):
    return b64(value.to_bytes(32, "big"))


def new_signing_key(kid):
    private = ec.generate_private_key(ec.SECP256R1())
    numbers = private.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": _b64_coord(numbers.x),
        "y": _b64_coord(numbers.y),
        "kid": kid,
        "use": "sig",
        "alg": "ES256",
    }
    return jwk


def load_state():
    if STATE.exists():
        return json.loads(STATE.read_text())
    state = {"kid": "idp-1", "jwk": new_signing_key("idp-1"), "generation": 1}
    write(STATE, state)
    return state


def rotate():
    state = load_state()
    generation = int(state.get("generation") or 1) + 1
    kid = "idp-%d" % generation
    state = {"kid": kid, "jwk": new_signing_key(kid), "generation": generation}
    write(STATE, state)
    return state


def ensure_tls():
    if CERT.exists() and KEY.exists():
        return
    import subprocess
    PRIVATE.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", str(KEY), "-out", str(CERT), "-days", "30", "-nodes",
            "-subj", "/CN=KER local IdP TEST ONLY",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True, capture_output=True,
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def send_json(self, payload, status=200, headers=None):
        body = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/.well-known/openid-configuration":
            self.send_json({"issuer": ISSUER, "jwks_uri": JWKS_URI})
            return
        if self.path == "/oauth2/v1/keys":
            self.send_response(302)
            self.send_header("Location", ISSUER + CDN_PATH)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == CDN_PATH:
            state = load_state()
            self.send_json({"keys": [state["jwk"]]})
            return
        if self.path == "/.well-known/http-message-signatures-directory":
            state = load_state()
            self.send_json({"keys": [state["jwk"]]})
            return
        if self.path == "/.well-known/did.json":
            state = load_state()
            ident = "did:web:127.0.0.1%%3A%d" % PORT
            kid = ident + "#" + state["kid"]
            self.send_json({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": ident,
                "verificationMethod": [{
                    "id": kid,
                    "type": "JsonWebKey",
                    "controller": ident,
                    "publicKeyJwk": state["jwk"],
                }],
                "assertionMethod": [kid],
            })
            return
        self.send_json({"error": "not found"}, 404)


def serve():
    ensure_tls()
    load_state()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT, KEY)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server
