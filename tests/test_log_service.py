"""
test_log_service.py — Phase 3: transparency log + signed checkpoints.

Covers VEC_Workflow.md §6 and threat T7 (log tampering is tamper-evident).
"""

from __future__ import annotations

from vec import crypto
from vec.log_service import TransparencyLog
from vec.merkle import MerkleLog


def _log() -> TransparencyLog:
    priv, _ = crypto.generate_keypair()
    return TransparencyLog(priv)


def test_append_yields_valid_inclusion_proof() -> None:
    """An appended record verifies against the current root via its proof."""
    log = _log()
    record = {"request_id": "r1", "chain": []}

    index, proof = log.append_record(record)

    assert index == 0
    assert MerkleLog.verify_inclusion(record, proof, log.current_root()) is True


def test_checkpoint_signature_is_valid() -> None:
    """A published checkpoint verifies under the log's public key."""
    log = _log()
    log.append_record({"request_id": "r1"})

    cp = log.checkpoint()

    assert cp.tree_size == 1
    assert cp.root == log.current_root()
    assert TransparencyLog.verify_checkpoint(cp, log.public_key) is True


def test_tampering_a_leaf_changes_root() -> None:
    """T7: editing a past leaf changes the root away from the signed checkpoint."""
    log = _log()
    log.append_record({"request_id": "r1", "chain": ["orig"]})
    log.append_record({"request_id": "r2", "chain": []})

    cp = log.checkpoint()  # snapshot the honest root
    assert TransparencyLog.verify_checkpoint(cp, log.public_key) is True

    # A malicious operator rewrites a stored leaf...
    log.tree.tamper_record(0, {"request_id": "r1", "chain": ["TAMPERED"]})

    # ...the recomputed root no longer matches the published checkpoint root.
    assert log.current_root() != cp.root


def test_checkpoint_rejected_under_wrong_key() -> None:
    """A checkpoint does not verify under a different (untrusted) key."""
    log = _log()
    log.append_record({"request_id": "r1"})
    cp = log.checkpoint()

    _, wrong_pub = crypto.generate_keypair()
    assert TransparencyLog.verify_checkpoint(cp, wrong_pub) is False
