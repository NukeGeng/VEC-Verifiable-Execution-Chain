"""Transparency-log checkpoint and append-only transition tests."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, replace

import pytest

from vec import crypto
from vec.log_service import TransparencyLog
from vec.merkle import MerkleLog


def _log(log_id: str = "test-log") -> TransparencyLog:
    priv, _ = crypto.generate_keypair()
    return TransparencyLog(priv, log_id=log_id)


def test_append_yields_valid_inclusion_proof() -> None:
    log = _log()
    record = {"request_id": "r1", "chain": []}

    index, proof = log.append_record(record)

    assert index == 0
    assert proof.tree_size == 1
    assert MerkleLog.verify_inclusion(record, proof, log.current_root())


def test_append_and_checkpoint_returns_one_anchored_receipt() -> None:
    log = _log()
    record = {"request_id": "r1"}

    receipt = log.append_and_checkpoint(record)

    assert receipt.index == 0
    assert receipt.proof.tree_size == receipt.checkpoint.tree_size == 1
    assert MerkleLog.verify_inclusion(
        record,
        receipt.proof,
        receipt.checkpoint.root,
    )


def test_checkpoint_signature_and_metadata_are_valid() -> None:
    log = _log("audit-log")
    log.append_record({"request_id": "r1"})

    checkpoint = log.checkpoint()

    assert checkpoint.version == 1
    assert checkpoint.log_id == "audit-log"
    assert checkpoint.key_id == crypto.public_key_id(log.public_key)
    assert TransparencyLog.verify_checkpoint(
        checkpoint,
        log.public_key,
        expected_log_id="audit-log",
    )


def test_checkpoint_is_frozen_and_same_size_is_idempotent() -> None:
    log = _log()
    first = log.checkpoint()

    assert log.checkpoint() is first
    with pytest.raises(FrozenInstanceError):
        first.root = "0" * 64  # type: ignore[misc]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", 2),
        ("log_id", "other-log"),
        ("tree_size", 99),
        ("root", "0" * 64),
        ("timestamp_ms", -1),
        ("key_id", "0" * 64),
    ],
)
def test_signed_checkpoint_mutation_is_rejected(field: str, value: object) -> None:
    log = _log()
    checkpoint = log.checkpoint()

    assert not TransparencyLog.verify_checkpoint(
        replace(checkpoint, **{field: value}),
        log.public_key,
        expected_log_id=log.log_id,
    )


def test_checkpoint_rejected_under_wrong_key_or_log_id() -> None:
    log = _log("audit-log")
    checkpoint = log.checkpoint()
    _, wrong_pub = crypto.generate_keypair()

    assert not TransparencyLog.verify_checkpoint(checkpoint, wrong_pub)
    assert not TransparencyLog.verify_checkpoint(
        checkpoint,
        log.public_key,
        expected_log_id="other-log",
    )


def test_historical_inclusion_and_consistency_transition() -> None:
    log = _log()
    first_record = {"request_id": "r1"}
    log.append_record(first_record)
    old = log.checkpoint()
    old_proof = log.inclusion_proof(0, old.tree_size)

    log.append_record({"request_id": "r2"})
    log.checkpoint()
    log.append_record({"request_id": "r3"})
    new = log.checkpoint()
    consistency = log.consistency_proof(old.tree_size, new.tree_size)

    assert MerkleLog.verify_inclusion(first_record, old_proof, old.root)
    assert TransparencyLog.verify_checkpoint_transition(
        old,
        new,
        consistency,
        log.public_key,
        expected_log_id=log.log_id,
    )


def test_checkpoint_transition_rejects_rollback() -> None:
    log = _log()
    log.append_record({"request_id": "r1"})
    old = log.checkpoint()
    log.append_record({"request_id": "r2"})
    new = log.checkpoint()

    assert not TransparencyLog.verify_checkpoint_transition(
        new,
        old,
        log.consistency_proof(old.tree_size, new.tree_size),
        log.public_key,
    )


def test_records_and_history_are_returned_as_immutable_snapshots() -> None:
    log = _log()
    record = {"nested": {"value": 1}}
    log.append_record(record)
    checkpoint = log.checkpoint()

    record["nested"]["value"] = 2
    returned = log.get_record(0)
    returned["nested"]["value"] = 3
    history = log.checkpoint_history()

    assert log.get_record(0) == {"nested": {"value": 1}}
    assert history == (checkpoint,)
    assert not hasattr(log, "tree")


def test_snapshot_is_detached_from_later_appends_and_mutation() -> None:
    log = _log()
    first = {"nested": {"value": 1}}
    first_receipt = log.append_and_checkpoint(first)
    snapshot = log.snapshot()

    log.append_and_checkpoint({"request_id": "r2"})
    returned = snapshot.get_record(0)
    returned["nested"]["value"] = 999

    assert snapshot.tree_size == 1
    assert snapshot.root == first_receipt.checkpoint.root
    assert snapshot.latest_checkpoint == first_receipt.checkpoint
    assert snapshot.get_record(0) == {"nested": {"value": 1}}
    assert MerkleLog.verify_inclusion(
        first,
        snapshot.inclusion_proof(0, 1),
        snapshot.root,
    )
    assert log.snapshot().tree_size == 2
