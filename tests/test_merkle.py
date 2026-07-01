"""
test_merkle.py — append-only Merkle transparency log (frozen module).

Threat T7: any edit to stored history must change the root, and inclusion
proofs must hold for every leaf — including odd-sized trees.
"""

from __future__ import annotations

import pytest

from vec.merkle import MerkleLog


def _log_with(n: int) -> MerkleLog:
    log = MerkleLog()
    for i in range(n):
        log.append({"request_id": f"r{i}", "n": i})
    return log


@pytest.mark.parametrize("size", [1, 2, 3, 4, 5, 8])
def test_inclusion_proof_valid_for_every_index(size: int) -> None:
    """Every leaf verifies against the current root, including odd-sized trees."""
    log = _log_with(size)
    root = log.root()
    for i in range(size):
        record = log.get_record(i)
        proof = log.inclusion_proof(i)
        assert MerkleLog.verify_inclusion(record, proof, root) is True


def test_tampering_a_leaf_changes_root() -> None:
    """Editing a stored leaf changes the root (tamper-evident)."""
    log = _log_with(4)
    old_root = log.root()

    log.tamper_record(1, {"request_id": "r1", "n": "HACKED"})

    assert log.root() != old_root


def test_stale_proof_fails_after_tamper() -> None:
    """A proof for the original record no longer validates against the new root."""
    log = _log_with(4)
    record = log.get_record(1)
    proof = log.inclusion_proof(1)

    log.tamper_record(1, {"request_id": "r1", "n": "HACKED"})

    assert MerkleLog.verify_inclusion(record, proof, log.root()) is False


def test_empty_log_has_stable_root() -> None:
    """An empty log has a well-defined root and out-of-range proofs raise."""
    log = MerkleLog()
    assert isinstance(log.root(), str)
    with pytest.raises(IndexError):
        log.inclusion_proof(0)
