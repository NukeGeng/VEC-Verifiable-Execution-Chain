"""Immutable RFC 6962-style Merkle tree with inclusion and consistency proofs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from . import crypto

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_ROOT = crypto.sha256_hex(b"")


def _leaf_hash(data: bytes) -> str:
    return crypto.sha256_hex(LEAF_PREFIX + data)


def _node_hash(left_hex: str, right_hex: str) -> str:
    return crypto.sha256_hex(
        NODE_PREFIX + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    )


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        raise ValueError("tree split requires at least two leaves")
    return 1 << ((n - 1).bit_length() - 1)


def _is_hash(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class InclusionProof:
    """Bottom-up audit path for one leaf in an exact tree-size snapshot."""

    leaf_index: int
    tree_size: int
    hashes: tuple[str, ...]

    def to_record(self) -> dict[str, Any]:
        return {
            "leaf_index": self.leaf_index,
            "tree_size": self.tree_size,
            "hashes": list(self.hashes),
        }


@dataclass(frozen=True, slots=True)
class ConsistencyProof:
    """Proof that an old tree is an append-only prefix of a newer tree."""

    old_size: int
    new_size: int
    hashes: tuple[str, ...]

    def to_record(self) -> dict[str, Any]:
        return {
            "old_size": self.old_size,
            "new_size": self.new_size,
            "hashes": list(self.hashes),
        }


class MerkleLog:
    """Append-only Merkle log storing immutable canonical record snapshots."""

    def __init__(self) -> None:
        self._records: list[bytes] = []
        self._leaves: list[str] = []

    def __len__(self) -> int:
        return len(self._leaves)

    def append(self, record: Any) -> int:
        """Append one canonical snapshot and return its zero-based index."""
        encoded = crypto.canonical(record)
        return self.append_canonical(encoded)

    def append_canonical(self, encoded: bytes) -> int:
        """Append validated canonical JSON bytes from persistent storage."""
        if not isinstance(encoded, bytes):
            raise TypeError("canonical record must be bytes")
        decoded = json.loads(encoded.decode("utf-8"))
        if crypto.canonical(decoded) != encoded:
            raise ValueError("stored record is not canonical JSON")
        leaf = _leaf_hash(encoded)
        self._records.append(encoded)
        self._leaves.append(leaf)
        return len(self._leaves) - 1

    def get_record(self, index: int) -> Any:
        """Return a newly decoded copy of a stored record."""
        if type(index) is not int:
            raise TypeError("record index must be an integer")
        return json.loads(self._records[index].decode("utf-8"))

    def canonical_records(self) -> tuple[bytes, ...]:
        """Return immutable canonical bytes for a detached point-in-time view."""
        return tuple(self._records)

    def _tree_size(self, tree_size: int | None) -> int:
        size = len(self) if tree_size is None else tree_size
        if type(size) is not int or not 0 <= size <= len(self):
            raise ValueError("tree size is outside the available log prefix")
        return size

    def _mth(self, start: int, end: int) -> str:
        count = end - start
        if count == 0:
            return EMPTY_ROOT
        if count == 1:
            return self._leaves[start]
        split = _largest_power_of_two_less_than(count)
        return _node_hash(
            self._mth(start, start + split),
            self._mth(start + split, end),
        )

    def root(self, tree_size: int | None = None) -> str:
        """Return the Merkle Tree Hash for the requested available prefix."""
        size = self._tree_size(tree_size)
        return self._mth(0, size)

    def _inclusion_path(self, index: int, start: int, end: int) -> tuple[str, ...]:
        if end - start == 1:
            return ()
        split_size = _largest_power_of_two_less_than(end - start)
        split = start + split_size
        if index < split:
            return self._inclusion_path(index, start, split) + (
                self._mth(split, end),
            )
        return self._inclusion_path(index, split, end) + (
            self._mth(start, split),
        )

    def inclusion_proof(
        self,
        index: int,
        tree_size: int | None = None,
    ) -> InclusionProof:
        """Return an audit path anchored to an exact historical tree size."""
        size = self._tree_size(tree_size)
        if type(index) is not int or not 0 <= index < size:
            raise IndexError("leaf index out of range")
        return InclusionProof(
            leaf_index=index,
            tree_size=size,
            hashes=self._inclusion_path(index, 0, size),
        )

    @staticmethod
    def verify_inclusion(record: Any, proof: InclusionProof, root: str) -> bool:
        """Verify a record against an index/size-bound inclusion proof."""
        if (
            not isinstance(proof, InclusionProof)
            or type(proof.leaf_index) is not int
            or type(proof.tree_size) is not int
            or not 0 <= proof.leaf_index < proof.tree_size
            or not _is_hash(root)
            or any(not _is_hash(item) for item in proof.hashes)
        ):
            return False
        try:
            computed = _leaf_hash(crypto.canonical(record))
            fn = proof.leaf_index
            sn = proof.tree_size - 1
            for sibling in proof.hashes:
                if sn == 0:
                    return False
                if (fn & 1) or fn == sn:
                    computed = _node_hash(sibling, computed)
                    while fn != 0 and (fn & 1) == 0:
                        fn >>= 1
                        sn >>= 1
                else:
                    computed = _node_hash(computed, sibling)
                fn >>= 1
                sn >>= 1
            return sn == 0 and computed == root
        except (TypeError, ValueError):
            return False

    def _consistency_subproof(
        self,
        old_size: int,
        start: int,
        end: int,
        complete_subtree: bool,
    ) -> tuple[str, ...]:
        count = end - start
        if old_size == count:
            return () if complete_subtree else (self._mth(start, end),)
        split_size = _largest_power_of_two_less_than(count)
        split = start + split_size
        if old_size <= split_size:
            return self._consistency_subproof(
                old_size,
                start,
                split,
                complete_subtree,
            ) + (self._mth(split, end),)
        return self._consistency_subproof(
            old_size - split_size,
            split,
            end,
            False,
        ) + (self._mth(start, split),)

    def consistency_proof(
        self,
        old_size: int,
        new_size: int | None = None,
    ) -> ConsistencyProof:
        """Prove that `old_size` is a prefix of `new_size`."""
        new = self._tree_size(new_size)
        if type(old_size) is not int or not 0 <= old_size <= new:
            raise ValueError("old tree size must be within the new tree prefix")
        hashes: tuple[str, ...] = ()
        if old_size not in (0, new):
            hashes = self._consistency_subproof(old_size, 0, new, True)
        return ConsistencyProof(old_size, new, hashes)

    @staticmethod
    def verify_consistency(
        old_root: str,
        new_root: str,
        proof: ConsistencyProof,
    ) -> bool:
        """Verify an RFC-style append-only consistency proof."""
        if (
            not isinstance(proof, ConsistencyProof)
            or type(proof.old_size) is not int
            or type(proof.new_size) is not int
            or not 0 <= proof.old_size <= proof.new_size
            or not _is_hash(old_root)
            or not _is_hash(new_root)
            or any(not _is_hash(item) for item in proof.hashes)
        ):
            return False

        old_size = proof.old_size
        new_size = proof.new_size
        if old_size == 0:
            return old_root == EMPTY_ROOT and not proof.hashes
        if old_size == new_size:
            return old_root == new_root and not proof.hashes

        fn = old_size - 1
        sn = new_size - 1
        while fn & 1:
            fn >>= 1
            sn >>= 1

        offset = 0
        if fn == 0:
            old_hash = new_hash = old_root
        else:
            if not proof.hashes:
                return False
            old_hash = new_hash = proof.hashes[0]
            offset = 1

        try:
            for sibling in proof.hashes[offset:]:
                if sn == 0:
                    return False
                if (fn & 1) or fn == sn:
                    old_hash = _node_hash(sibling, old_hash)
                    new_hash = _node_hash(sibling, new_hash)
                    while fn != 0 and (fn & 1) == 0:
                        fn >>= 1
                        sn >>= 1
                else:
                    new_hash = _node_hash(new_hash, sibling)
                fn >>= 1
                sn >>= 1
        except ValueError:
            return False
        return sn == 0 and old_hash == old_root and new_hash == new_root
