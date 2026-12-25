"""Issue Level 2 receipts for a running watch. TEST KEYS ONLY.

The Merkle leaf is the Level 1 record bytes. Each receipt is an RFC 9942
inclusion receipt with a detached payload. The Level 2 checkpoint head is
the Merkle root.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import cbor2

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO / "verifier"))
import rfc9162  # noqa: E402
import verify  # noqa: E402

from common import WITNESS, now, write  # noqa: E402

KID = "local-log-1"


def receipt_for(private, entries, index):
    root = rfc9162.merkle_root(entries)
    path = rfc9162.inclusion_path(index, entries)
    proof = cbor2.dumps([len(entries), index, path], canonical=True)
    protected = cbor2.dumps({1: -8, 4: KID.encode(), 395: 1}, canonical=True)
    unprotected = {396: {-1: [proof]}}
    signed = cbor2.dumps(["Signature1", protected, b"", root], canonical=True)
    signature = private.sign(signed)
    return cbor2.dumps(
        cbor2.CBORTag(18, [protected, unprotected, None, signature]),
        canonical=True,
    ), root


def level2_record(level1, receipt):
    tag = cbor2.loads(level1)
    protected, _, payload, signature = tag.value
    return cbor2.dumps(
        cbor2.CBORTag(18, [protected, {394: [receipt]}, payload, signature]),
        canonical=True,
    )


def write_level2(out, records, private, witness=WITNESS):
    if not records:
        return None
    out = Path(out)
    folder = out / "level2"
    folder.mkdir(parents=True, exist_ok=True)
    entries = [item["raw"] for item in records]
    root = None
    for index, item in enumerate(records):
        receipt, root = receipt_for(private, entries, index)
        number = item["path"].name.split("-", 1)[0]
        write(folder / (number + "-with-receipt.cose"), level2_record(item["raw"], receipt))
    checkpoint = {
        "witness": witness,
        "head": "sha256:" + verify.b64(root),
        "size": len(records),
        "issuedAt": now(),
    }
    body = verify.jcs(checkpoint).encode()
    header = {1: -8, 3: "application/json", 4: KID.encode()}
    header[15] = {1: witness}
    protected = cbor2.dumps(header, canonical=True)
    signed = cbor2.dumps(["Signature1", protected, b"", body], canonical=True)
    raw = cbor2.dumps(
        cbor2.CBORTag(18, [protected, {}, body, private.sign(signed)]),
        canonical=True,
    )
    write(folder / "checkpoint.cose", raw)
    write(folder / "checkpoint.payload.json", checkpoint)
    return checkpoint
