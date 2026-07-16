"""Transparency-log facade with immutable signed checkpoints."""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from typing import Any, Iterator

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import crypto
from .merkle import ConsistencyProof, InclusionProof, MerkleLog


def _is_hash(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class Checkpoint:
    """Signed tree snapshot. The public key remains an external trust anchor."""

    version: int
    log_id: str
    tree_size: int
    root: str
    timestamp_ms: int
    key_id: str
    signature: str = ""

    def core(self) -> dict[str, Any]:
        """Return the signed portion of this checkpoint."""
        return {
            "version": self.version,
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "root": self.root,
            "timestamp_ms": self.timestamp_ms,
            "key_id": self.key_id,
        }

    def to_record(self) -> dict[str, Any]:
        """Return a JSON-compatible signed checkpoint record."""
        return {**self.core(), "signature": self.signature}

    @classmethod
    def from_record(cls, record: dict[str, Any]) -> "Checkpoint":
        """Parse a checkpoint record without treating its fields as trusted."""
        return cls(
            version=record["version"],
            log_id=record["log_id"],
            tree_size=record["tree_size"],
            root=record["root"],
            timestamp_ms=record["timestamp_ms"],
            key_id=record["key_id"],
            signature=record["signature"],
        )


@dataclass(frozen=True, slots=True)
class LogReceipt:
    """One append result anchored by a checkpoint at the same tree size."""

    index: int
    proof: InclusionProof
    checkpoint: Checkpoint


def sign_checkpoint(
    log_key: Ed25519PrivateKey,
    log_id: str,
    tree_size: int,
    root: str,
) -> Checkpoint:
    """Create one immutable checkpoint signed by the supplied log key."""
    unsigned = Checkpoint(
        version=1,
        log_id=log_id,
        tree_size=tree_size,
        root=root,
        timestamp_ms=time.time_ns() // 1_000_000,
        key_id=crypto.public_key_id(log_key.public_key()),
    )
    return replace(
        unsigned,
        signature=crypto.sign(log_key, crypto.canonical(unsigned.core())),
    )


class TransparencyLog:
    """Append-only records, RFC-style proofs, and monotonic checkpoints."""

    def __init__(
        self,
        log_key: Ed25519PrivateKey,
        log_id: str = "vec-demo",
    ) -> None:
        if not log_id:
            raise ValueError("log id must be non-empty")
        self._tree = MerkleLog()
        self._key = log_key
        self._log_id = log_id
        self._checkpoints: list[Checkpoint] = []

    def __len__(self) -> int:
        return len(self._tree)

    @property
    def log_id(self) -> str:
        return self._log_id

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._key.public_key()

    def append_record(self, record: Any) -> tuple[int, InclusionProof]:
        """Append an immutable record snapshot and return its current audit path."""
        index = self._tree.append(record)
        return index, self._tree.inclusion_proof(index)

    def append_and_checkpoint(self, record: Any) -> LogReceipt:
        """Append a record and immediately anchor it under a signed checkpoint."""
        index, proof = self.append_record(record)
        return LogReceipt(index=index, proof=proof, checkpoint=self.checkpoint())

    def get_record(self, index: int) -> Any:
        """Return a fresh copy of one record."""
        return self._tree.get_record(index)

    def iter_records(self) -> Iterator[Any]:
        """Yield fresh record copies in append order."""
        for index in range(len(self)):
            yield self.get_record(index)

    def checkpoint(self) -> Checkpoint:
        """Return the existing checkpoint at this size, or sign a new one."""
        size = len(self)
        root = self.current_root()
        latest = self.latest_checkpoint
        if latest is not None and latest.tree_size == size:
            if latest.root != root:
                raise RuntimeError("same tree size produced a different root")
            return latest

        checkpoint = sign_checkpoint(self._key, self._log_id, size, root)
        self._checkpoints.append(checkpoint)
        return checkpoint

    @property
    def latest_checkpoint(self) -> Checkpoint | None:
        """Return the latest signed snapshot, if one was published."""
        return self._checkpoints[-1] if self._checkpoints else None

    def checkpoint_at_size(self, tree_size: int) -> Checkpoint | None:
        """Return the checkpoint for an exact historical size, if published."""
        for checkpoint in reversed(self._checkpoints):
            if checkpoint.tree_size == tree_size:
                return checkpoint
        return None

    def checkpoint_history(self) -> tuple[Checkpoint, ...]:
        """Return immutable checkpoint history ordered by tree size."""
        return tuple(self._checkpoints)

    @staticmethod
    def verify_checkpoint(
        checkpoint: Checkpoint,
        log_pub: Ed25519PublicKey,
        expected_log_id: str | None = None,
    ) -> bool:
        """Verify checkpoint shape, signer fingerprint, identity, and signature."""
        try:
            shape_valid = (
                isinstance(checkpoint, Checkpoint)
                and checkpoint.version == 1
                and bool(checkpoint.log_id)
                and type(checkpoint.tree_size) is int
                and checkpoint.tree_size >= 0
                and type(checkpoint.timestamp_ms) is int
                and checkpoint.timestamp_ms >= 0
                and _is_hash(checkpoint.root)
                and checkpoint.key_id == crypto.public_key_id(log_pub)
                and (
                    expected_log_id is None
                    or checkpoint.log_id == expected_log_id
                )
            )
        except (TypeError, ValueError):
            return False
        return shape_valid and crypto.verify(
            log_pub,
            crypto.canonical(checkpoint.core()),
            checkpoint.signature,
        )

    @staticmethod
    def verify_checkpoint_transition(
        old: Checkpoint,
        new: Checkpoint,
        proof: ConsistencyProof,
        log_pub: Ed25519PublicKey,
        expected_log_id: str | None = None,
    ) -> bool:
        """Verify two snapshots and that the new tree extends the old tree."""
        if not (
            TransparencyLog.verify_checkpoint(old, log_pub, expected_log_id)
            and TransparencyLog.verify_checkpoint(new, log_pub, expected_log_id)
            and isinstance(proof, ConsistencyProof)
            and old.log_id == new.log_id
            and new.tree_size >= old.tree_size
            and proof.old_size == old.tree_size
            and proof.new_size == new.tree_size
        ):
            return False
        return MerkleLog.verify_consistency(old.root, new.root, proof)

    def current_root(self) -> str:
        return self._tree.root()

    def root_at(self, tree_size: int) -> str:
        return self._tree.root(tree_size)

    def inclusion_proof(
        self,
        index: int,
        tree_size: int | None = None,
    ) -> InclusionProof:
        return self._tree.inclusion_proof(index, tree_size)

    def consistency_proof(
        self,
        old_size: int,
        new_size: int | None = None,
    ) -> ConsistencyProof:
        return self._tree.consistency_proof(old_size, new_size)
