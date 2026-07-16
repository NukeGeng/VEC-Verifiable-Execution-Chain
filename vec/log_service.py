"""
log_service.py — Phase 3: transparency log service with signed checkpoints.

WORKFLOW: VEC_Workflow.md §6.
Wraps merkle.MerkleLog and adds:
  * append a completed Envelope record (and Anomaly events, §8),
  * periodic SIGNED checkpoints {tree_size, root, timestamp},
  * inclusion proofs for external verification.

>>> IMPLEMENT the bodies marked TODO. merkle.MerkleLog is already done. <<<
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import crypto
from .merkle import MerkleLog


@dataclass
class Checkpoint:
    tree_size: int
    root: str
    timestamp: float
    signature: str = ""

    def core(self) -> dict[str, Any]:
        """The signed portion of the checkpoint (everything except signature)."""
        return {
            "tree_size": self.tree_size,
            "root": self.root,
            "timestamp": self.timestamp,
        }


class TransparencyLog:
    """Append-only log + signed checkpoints. Log holds its own signing key."""

    def __init__(self, log_key: Ed25519PrivateKey) -> None:
        self._tree = MerkleLog()
        self._key = log_key

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._key.public_key()

    def append_record(self, record: Any) -> tuple[int, list[tuple[str, str]]]:
        """
        Append `record` (workflow §6 step 1-4); return (index, inclusion_proof).
        The proof lets an external party verify the record is in the log without
        trusting the operator.
        """
        index = self._tree.append(record)
        proof = self._tree.inclusion_proof(index)
        return index, proof

    def checkpoint(self) -> Checkpoint:
        """
        Publish a signed checkpoint over the current tree (workflow §6 step 5-7).
        The signed {tree_size, root, timestamp} is an undeniable snapshot of
        history at this point.
        """
        cp = Checkpoint(
            tree_size=len(self._tree),
            root=self._tree.root(),
            timestamp=time.time(),
        )
        cp.signature = crypto.sign(self._key, crypto.canonical(cp.core()))
        return cp

    @staticmethod
    def verify_checkpoint(cp: Checkpoint, log_pub: Ed25519PublicKey) -> bool:
        """Verify the checkpoint signature under the log's public key."""
        return crypto.verify(log_pub, crypto.canonical(cp.core()), cp.signature)

    def current_root(self) -> str:
        return self._tree.root()

    # Used by the LOG_TAMPER detection demo (workflow §8): expose tree so a test
    # can mutate a past leaf and show root != published checkpoint root.
    @property
    def tree(self) -> MerkleLog:
        return self._tree
