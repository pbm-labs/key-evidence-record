"""Anchor a checkpoint on a local Anvil chain. TEST ONLY.

The chain runs on this machine. It is not a public network. The proof is
an evm-receipt-proof: the transaction data is the checkpoint hash, and the
receipt is included under the block receipts root.
"""

from __future__ import annotations

import json
import subprocess
import time
import urllib.request
from pathlib import Path

import cbor2

from common import PRIVATE, write

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
import sys
sys.path.insert(0, str(REPO / "verifier"))
import evm  # noqa: E402
import verify  # noqa: E402

RPC = "http://127.0.0.1:8545"
CHAIN_ID = 31337
ANVIL = "/Users/buitre/.foundry/bin/anvil"
STATE = PRIVATE / "anvil.pid"


def rpc(method, params):
    request = urllib.request.Request(
        RPC,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        payload = json.loads(response.read())
    if "error" in payload:
        raise RuntimeError(payload["error"])
    return payload["result"]


def hex_bytes(value):
    if value in (None, "0x", "0x0"):
        return b""
    text = value[2:] if str(value).startswith("0x") else str(value)
    if len(text) % 2:
        text = "0" + text
    return bytes.fromhex(text)


def hex_int(value):
    if value in (None, "0x"):
        return 0
    return int(value, 16)


def ensure_anvil():
    try:
        rpc("eth_chainId", [])
        return
    except (OSError, RuntimeError, TimeoutError):
        pass
    PRIVATE.mkdir(parents=True, exist_ok=True)
    log = open(PRIVATE / "anvil.log", "ab")
    proc = subprocess.Popen(
        [ANVIL, "--port", "8545", "--chain-id", str(CHAIN_ID), "--silent"],
        stdout=log, stderr=log,
    )
    STATE.write_text(str(proc.pid) + "\n")
    for _ in range(40):
        try:
            rpc("eth_chainId", [])
            return
        except (OSError, RuntimeError, TimeoutError):
            time.sleep(0.15)
    raise RuntimeError("anvil did not start")


def header_rlp(block):
    fields = [
        hex_bytes(block["parentHash"]),
        hex_bytes(block["sha3Uncles"]),
        hex_bytes(block["miner"]),
        hex_bytes(block["stateRoot"]),
        hex_bytes(block["transactionsRoot"]),
        hex_bytes(block["receiptsRoot"]),
        hex_bytes(block["logsBloom"]),
        hex_int(block["difficulty"]),
        hex_int(block["number"]),
        hex_int(block["gasLimit"]),
        hex_int(block["gasUsed"]),
        hex_int(block["timestamp"]),
        hex_bytes(block["extraData"]),
        hex_bytes(block["mixHash"]),
        hex_bytes(block["nonce"]),
    ]
    if block.get("baseFeePerGas") is not None:
        fields.append(hex_int(block["baseFeePerGas"]))
    if block.get("withdrawalsRoot") is not None:
        fields.append(hex_bytes(block["withdrawalsRoot"]))
    if block.get("blobGasUsed") is not None:
        fields.append(hex_int(block["blobGasUsed"]))
    if block.get("excessBlobGas") is not None:
        fields.append(hex_int(block["excessBlobGas"]))
    if block.get("parentBeaconBlockRoot") is not None:
        fields.append(hex_bytes(block["parentBeaconBlockRoot"]))
    if block.get("requestsHash") is not None:
        fields.append(hex_bytes(block["requestsHash"]))
    return evm.rlp_encode(fields)


def receipt_bytes(receipt):
    logs = []
    for item in receipt.get("logs") or []:
        logs.append([
            hex_bytes(item["address"]),
            [hex_bytes(topic) for topic in item.get("topics") or []],
            hex_bytes(item["data"]),
        ])
    encoded = evm.rlp_encode([
        hex_int(receipt["status"]),
        hex_int(receipt["cumulativeGasUsed"]),
        hex_bytes(receipt["logsBloom"]),
        logs,
    ])
    kind = hex_int(receipt.get("type") or "0x0")
    if kind:
        return bytes([kind]) + encoded
    return encoded


def remember_block(bundle_trust, block_hash_hex):
    bundle_trust.mkdir(parents=True, exist_ok=True)
    path = bundle_trust / "evm-block-hashes"
    existing = []
    if path.exists():
        existing = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    digest = block_hash_hex[2:] if block_hash_hex.startswith("0x") else block_hash_hex
    if digest not in existing:
        existing.append(digest)
    write(path, "\n".join(existing) + "\n")
    write(bundle_trust / "evm-block-hash", digest + "\n")


def anchor_checkpoint(checkpoint_hash, out_path, bundle_trust):
    ensure_anvil()
    account = rpc("eth_accounts", [])[0]
    tx_hash = rpc("eth_sendTransaction", [{
        "from": account,
        "to": "0x0000000000000000000000000000000000000001",
        "data": "0x" + checkpoint_hash.encode().hex(),
        "gas": "0x7530",
    }])
    receipt = None
    for _ in range(40):
        receipt = rpc("eth_getTransactionReceipt", [tx_hash])
        if receipt:
            break
        time.sleep(0.15)
    if not receipt:
        raise RuntimeError("anvil receipt did not arrive")
    block = rpc("eth_getBlockByHash", [receipt["blockHash"], False])
    raw_tx = hex_bytes(rpc("eth_getRawTransactionByHash", [tx_hash]))
    receipts = []
    for item_hash in block["transactions"]:
        item = rpc("eth_getTransactionReceipt", [item_hash])
        receipts.append(receipt_bytes(item))
    pairs = [(evm.rlp_encode(index), receipts[index]) for index in range(len(receipts))]
    index = hex_int(receipt["transactionIndex"])
    header = header_rlp(block)
    block_hash = evm.keccak256(header)
    if block_hash != hex_bytes(block["hash"]):
        raise RuntimeError("reconstructed header hash does not match the block")
    receipts_root = evm.header_receipts_root(header)
    proof = evm.prove(pairs, evm.rlp_encode(index))
    proof_map = {
        1: CHAIN_ID,
        2: block_hash,
        3: header,
        4: raw_tx,
        5: receipts[index],
        6: proof,
        7: receipts_root,
    }
    proof_bytes = cbor2.dumps(proof_map, canonical=True)
    write(out_path, proof_bytes)
    remember_block(bundle_trust, block["hash"])
    return proof_bytes, "local Anvil chain 31337 (TEST)"
