"""RFC 9162 SHA-256 Merkle trees, as used by RFC 9942 receipts."""

from __future__ import annotations

import hashlib


def leaf_hash(entry):
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def largest_power_of_two_below(n):
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def merkle_root(entries):
    if not entries:
        return hashlib.sha256(b"").digest()
    if len(entries) == 1:
        return leaf_hash(entries[0])
    split = largest_power_of_two_below(len(entries))
    return node_hash(merkle_root(entries[:split]), merkle_root(entries[split:]))


def inclusion_path(index, entries):
    size = len(entries)
    if index < 0 or index >= size:
        raise ValueError("leaf index out of range")
    if size == 1:
        return []
    split = largest_power_of_two_below(size)
    if index < split:
        return inclusion_path(index, entries[:split]) + [merkle_root(entries[split:])]
    return inclusion_path(index - split, entries[split:]) + [merkle_root(entries[:split])]


def root_from_inclusion(entry, index, size, path):
    if index < 0 or index >= size:
        raise ValueError("leaf index out of range")
    hashed = leaf_hash(entry)
    fn = index
    sn = size - 1
    for sibling in path:
        if sn == 0:
            raise ValueError("inclusion path is longer than the tree")
        if fn % 2 == 1 or fn == sn:
            hashed = node_hash(sibling, hashed)
            while fn % 2 == 0 and fn != 0:
                fn //= 2
                sn //= 2
        else:
            hashed = node_hash(hashed, sibling)
        fn //= 2
        sn //= 2
    if sn != 0:
        raise ValueError("inclusion path is shorter than the tree")
    return hashed
