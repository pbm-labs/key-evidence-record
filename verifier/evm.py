"""Minimal Ethereum RLP, Keccak-256 and receipt-trie proofs.

Used only to check an evm-receipt-proof. Test vectors only.
"""

from __future__ import annotations

import subprocess


def keccak256(data):
    result = subprocess.run(
        ["openssl", "dgst", "-keccak-256", "-binary"],
        input=data, capture_output=True, check=True,
    )
    return result.stdout


def rlp_encode(item):
    if isinstance(item, bool):
        raise TypeError("bool is not an RLP integer here")
    if isinstance(item, int):
        if item == 0:
            return b"\x80"
        raw = item.to_bytes((item.bit_length() + 7) // 8, "big")
        return rlp_encode(raw)
    if isinstance(item, (bytes, bytearray)):
        data = bytes(item)
        if len(data) == 1 and data[0] < 0x80:
            return data
        return _len_prefix(data, 0x80)
    if isinstance(item, list):
        payload = b"".join(rlp_encode(part) for part in item)
        return _len_prefix(payload, 0xc0)
    raise TypeError(type(item))


def _len_prefix(data, offset):
    if len(data) < 56:
        return bytes([offset + len(data)]) + data
    length = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(length)]) + length + data


def rlp_decode(data):
    item, rest = _rlp_item(data)
    if rest:
        raise ValueError("trailing bytes after RLP item")
    return item


def _rlp_item(data):
    if not data:
        raise ValueError("empty RLP")
    prefix = data[0]
    if prefix < 0x80:
        return data[:1], data[1:]
    if prefix < 0xb8:
        length = prefix - 0x80
        return data[1:1 + length], data[1 + length:]
    if prefix < 0xc0:
        length_of_length = prefix - 0xb7
        length = int.from_bytes(data[1:1 + length_of_length], "big")
        start = 1 + length_of_length
        return data[start:start + length], data[start + length:]
    if prefix < 0xf8:
        length = prefix - 0xc0
        return _rlp_list(data[1:1 + length]), data[1 + length:]
    length_of_length = prefix - 0xf7
    length = int.from_bytes(data[1:1 + length_of_length], "big")
    start = 1 + length_of_length
    return _rlp_list(data[start:start + length]), data[start + length:]


def _rlp_list(payload):
    items = []
    rest = payload
    while rest:
        item, rest = _rlp_item(rest)
        items.append(item)
    return items


def nibbles(data):
    out = []
    for byte in data:
        out.append(byte >> 4)
        out.append(byte & 0x0F)
    return out


def prefix_nibbles(flag, path):
    odd = len(path) % 2 == 1
    first = (2 * flag) + (1 if odd else 0)
    if odd:
        packed = bytes([first * 16 + path[0]])
        path = path[1:]
    else:
        packed = bytes([first * 16])
    for i in range(0, len(path), 2):
        packed += bytes([path[i] * 16 + path[i + 1]])
    return packed


def _decode_prefix(packed):
    path = nibbles(packed)
    flag = path[0] >> 1
    if path[0] & 1:
        return flag, path[1:]
    return flag, path[2:]


def _child_ref(node):
    encoded = rlp_encode(node)
    if len(encoded) < 32:
        return node
    return keccak256(encoded)


def _build(pairs, depth):
    if len(pairs) == 1:
        key, value = pairs[0]
        return [prefix_nibbles(1, nibbles(key)[depth:]), value]
    branch = [b""] * 17
    groups = {}
    for key, value in pairs:
        key_nibbles = nibbles(key)
        groups.setdefault(key_nibbles[depth], []).append((key, value))
    for nibble, group in groups.items():
        branch[nibble] = _child_ref(_build(group, depth + 1))
    return branch


def trie_root(pairs):
    if not pairs:
        return keccak256(rlp_encode(b""))
    return keccak256(rlp_encode(_build(pairs, 0)))


def prove(pairs, key):
    proof = []
    _prove(_build(pairs, 0), pairs, key, 0, proof)
    return proof


def _prove(node, pairs, key, depth, proof):
    proof.append(rlp_encode(node))
    if len(node) == 2:
        return
    nibble = nibbles(key)[depth]
    child_pairs = [pair for pair in pairs if nibbles(pair[0])[depth] == nibble]
    _prove(_build(child_pairs, depth + 1), child_pairs, key, depth + 1, proof)


def verify_proof(root, key, value, proof):
    if not proof:
        return False
    remaining = nibbles(key)
    expected = root
    for encoded in proof:
        if keccak256(encoded) != expected and encoded != expected:
            return False
        node = rlp_decode(encoded)
        if not isinstance(node, list):
            return False
        if len(node) == 2:
            flag, path = _decode_prefix(node[0])
            return flag == 1 and path == remaining and node[1] == value
        if len(node) != 17 or not remaining:
            return False
        child = node[remaining[0]]
        remaining = remaining[1:]
        if child == b"":
            return False
        if isinstance(child, list):
            expected = rlp_encode(child)
        else:
            expected = child
    return False


def header_receipts_root(header_rlp):
    header = rlp_decode(header_rlp)
    if not isinstance(header, list) or len(header) < 6:
        raise ValueError("block header is not an RLP list")
    root = header[5]
    if not isinstance(root, (bytes, bytearray)) or len(root) != 32:
        raise ValueError("receipts root is not 32 bytes")
    return bytes(root)


def decode_signed_transaction(raw):
    """Return (fields, data) for a legacy or typed signed transaction.

    A typed transaction is type || rlp(payload). The data field sits at
    index 5 on a legacy transaction, index 6 on type 1, and index 7 on
    types 2 and 3.
    """
    data = bytes(raw)
    if not data:
        raise ValueError("empty transaction")
    if data[0] >= 0xc0:
        fields = rlp_decode(data)
        if not isinstance(fields, list) or len(fields) < 6:
            raise ValueError("legacy transaction is not an RLP list")
        return fields, fields[5]
    kind = data[0]
    fields = rlp_decode(data[1:])
    if not isinstance(fields, list):
        raise ValueError("typed transaction is not an RLP list")
    if kind == 1:
        if len(fields) < 7:
            raise ValueError("type 1 transaction is short")
        return fields, fields[6]
    if kind in (2, 3):
        if len(fields) < 8:
            raise ValueError("type %d transaction is short" % kind)
        return fields, fields[7]
    raise ValueError("unsupported transaction type %d" % kind)
