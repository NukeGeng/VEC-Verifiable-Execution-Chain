"""
merkle.py — Append-only Merkle transparency log.

PURPOSE
-------
The signed chain proves what happened to a request *in flight*. But an attacker
who later compromises the audit store could try to DELETE or REWRITE history.
A Merkle transparency log makes that tamper-EVIDENT:

  * Every completed request is appended as a leaf.
  * The log publishes a single root hash. Changing ANY past leaf changes the
    root, so a published root acts as a tamper-evident fingerprint of the whole
    history.
  * An *inclusion proof* lets anyone verify "entry i is in the log" against the
    root, without trusting the log operator.

This is the same construction behind Certificate Transparency (RFC 6962) and
Sigstore's Rekor — NOT a blockchain. No mining, no consensus, no coin.

We use domain separation (0x00 for leaves, 0x01 for internal nodes) so an
attacker cannot pass an internal node off as a leaf (second-preimage defense).
"""

from __future__ import annotations

import hashlib
from typing import Any

from . import crypto

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def _leaf_hash(data: bytes) -> str:
    return hashlib.sha256(LEAF_PREFIX + data).hexdigest()


def _node_hash(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(
        NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    ).hexdigest()


class MerkleLog:
    """A minimal append-only Merkle log over arbitrary JSON records."""

    def __init__(self) -> None:
        self._leaves: list[str] = []          # leaf hashes
        self._records: list[Any] = []         # the original records (for display)

    def __len__(self) -> int:
        return len(self._leaves)

    def append(self, record: Any) -> int:
        """Append a record; return its index."""
        self._records.append(record)
        self._leaves.append(_leaf_hash(crypto.canonical(record)))
        return len(self._leaves) - 1

    def get_record(self, index: int) -> Any:
        return self._records[index]

    # --- root --------------------------------------------------------------- #

    def root(self) -> str:
        """Compute the current Merkle root over all leaves."""
        if not self._leaves:
            return hashlib.sha256(b"").hexdigest()
        return self._root_of(self._leaves)

    @staticmethod
    def _root_of(level: list[str]) -> str:
        while len(level) > 1:
            nxt: list[str] = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else level[i]  # dup last
                nxt.append(_node_hash(left, right))
            level = nxt
        return level[0]

    # --- inclusion proof ---------------------------------------------------- #

    def inclusion_proof(self, index: int) -> list[tuple[str, str]]:
        """
        Audit path for leaf `index`: a list of (sibling_hash, side) where side is
        'L' or 'R' telling which side the sibling sits on.
        """
        if not (0 <= index < len(self._leaves)):
            raise IndexError("leaf index out of range")

        proof: list[tuple[str, str]] = []
        level = list(self._leaves)
        idx = index
        while len(level) > 1:
            if idx % 2 == 0:                      # node is a left child
                sibling = level[idx + 1] if idx + 1 < len(level) else level[idx]
                proof.append((sibling, "R"))
            else:                                  # node is a right child
                proof.append((level[idx - 1], "L"))
            nxt = []
            for i in range(0, len(level), 2):
                left = level[i]
                right = level[i + 1] if i + 1 < len(level) else level[i]
                nxt.append(_node_hash(left, right))
            level = nxt
            idx //= 2
        return proof

    @staticmethod
    def verify_inclusion(record: Any, proof: list[tuple[str, str]], root: str) -> bool:
        """Recompute the root from a record + its audit path and compare."""
        h = _leaf_hash(crypto.canonical(record))
        for sibling, side in proof:
            h = _node_hash(sibling, h) if side == "L" else _node_hash(h, sibling)
        return h == root

    # --- demo helper: simulate an attacker editing stored history ----------- #

    def tamper_record(self, index: int, new_record: Any) -> None:
        """Overwrite a stored record in place (simulates a malicious operator)."""
        self._records[index] = new_record
        self._leaves[index] = _leaf_hash(crypto.canonical(new_record))
