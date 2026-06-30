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

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .merkle import MerkleLog


@dataclass
class Checkpoint:
    tree_size: int
    root: str
    timestamp: float
    signature: str = ""

    def core(self) -> dict[str, Any]:
        """TODO: signed fields (everything except signature)."""
        raise NotImplementedError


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
        TODO (workflow §6 step 1-4): append `record`, return (index, inclusion_proof).
        Use self._tree.append(...) and self._tree.inclusion_proof(...).
        """
        raise NotImplementedError

    def checkpoint(self) -> Checkpoint:
        """
        TODO (workflow §6 step 5-7): build Checkpoint{tree_size=len(tree),
        root=tree.root(), timestamp=now}, sign canonical(core) with self._key.
        """
        raise NotImplementedError

    @staticmethod
    def verify_checkpoint(cp: Checkpoint, log_pub: Ed25519PublicKey) -> bool:
        """TODO: verify checkpoint signature under log_pub."""
        raise NotImplementedError

    def current_root(self) -> str:
        return self._tree.root()

    # Used by the LOG_TAMPER detection demo (workflow §8): expose tree so a test
    # can mutate a past leaf and show root != published checkpoint root.
    @property
    def tree(self) -> MerkleLog:
        return self._tree
