"""RFC-style Merkle roots, immutable records, and append-only proofs."""

from __future__ import annotations

from dataclasses import replace

import pytest

from vec.merkle import EMPTY_ROOT, MerkleLog

ROOT_VECTORS = {
    0: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    1: "db3426e878068d28d269b6c87172322ce5372b65756d0789001d34835f601c03",
    2: "cb00989d94a569c0a678ae042b63dcd4625db96440517f37a6eb7976ea24ed4b",
    3: "725d5230db68f557470dc35f1d8865813acd7ebb07ad152774141decbae71327",
    5: "b6748f6ed7a99de7da84fd97e1a3bac6fab8999f4a43695cab9528a2de431147",
    8: "3b85a9626c1ccb64c6b95ec7fa64888defe2cf12e39e77e10812ce5fcb9cb58e",
}


def _log_with(size: int) -> MerkleLog:
    log = MerkleLog()
    for value in range(size):
        log.append(value)
    return log


@pytest.mark.parametrize(("size", "expected"), ROOT_VECTORS.items())
def test_known_rfc_tree_hash_vectors(size: int, expected: str) -> None:
    assert _log_with(size).root() == expected


def test_inclusion_proof_for_every_index_and_size() -> None:
    for size in range(1, 18):
        log = _log_with(size)
        root = log.root()
        for index in range(size):
            proof = log.inclusion_proof(index)
            assert proof.leaf_index == index
            assert proof.tree_size == size
            assert MerkleLog.verify_inclusion(index, proof, root)


def test_historical_inclusion_remains_valid_after_append() -> None:
    log = _log_with(5)
    old_root = log.root()
    proof = log.inclusion_proof(2)
    log.append(5)
    log.append(6)

    assert MerkleLog.verify_inclusion(2, proof, old_root)
    assert not MerkleLog.verify_inclusion(2, proof, log.root())


def test_records_are_immutable_snapshots() -> None:
    original = {"nested": {"amount": 100}}
    log = MerkleLog()
    log.append(original)
    root = log.root()

    original["nested"]["amount"] = 999
    returned = log.get_record(0)
    returned["nested"]["amount"] = 777

    assert log.get_record(0) == {"nested": {"amount": 100}}
    assert log.root() == root
    assert MerkleLog.verify_inclusion(
        {"nested": {"amount": 100}},
        log.inclusion_proof(0),
        root,
    )


def test_failed_canonicalization_does_not_mutate_log() -> None:
    log = _log_with(2)
    before = len(log), log.root()

    with pytest.raises(TypeError):
        log.append({"not-json": {1, 2}})

    assert (len(log), log.root()) == before


def test_inclusion_verifier_fails_closed_on_bad_proofs() -> None:
    log = _log_with(5)
    proof = log.inclusion_proof(3)
    root = log.root()

    assert not MerkleLog.verify_inclusion(999, proof, root)
    assert not MerkleLog.verify_inclusion(
        3, replace(proof, hashes=proof.hashes[:-1]), root
    )
    assert not MerkleLog.verify_inclusion(
        3, replace(proof, hashes=proof.hashes + ("0" * 64,)), root
    )
    assert not MerkleLog.verify_inclusion(
        3, replace(proof, hashes=("not-a-hash",) + proof.hashes[1:]), root
    )
    assert not MerkleLog.verify_inclusion(3, proof, "not-a-root")


def test_every_tree_prefix_has_a_valid_consistency_proof() -> None:
    log = _log_with(32)
    for new_size in range(33):
        new_root = log.root(new_size)
        for old_size in range(new_size + 1):
            proof = log.consistency_proof(old_size, new_size)
            assert MerkleLog.verify_consistency(
                log.root(old_size),
                new_root,
                proof,
            ), (old_size, new_size, proof)


def test_consistency_verifier_rejects_corruption_and_rollback() -> None:
    log = _log_with(8)
    proof = log.consistency_proof(3, 8)
    old_root = log.root(3)
    new_root = log.root(8)

    assert not MerkleLog.verify_consistency(
        old_root, new_root, replace(proof, hashes=proof.hashes[:-1])
    )
    assert not MerkleLog.verify_consistency(
        old_root, new_root, replace(proof, hashes=proof.hashes + ("0" * 64,))
    )
    assert not MerkleLog.verify_consistency(
        old_root,
        new_root,
        replace(proof, hashes=("f" * 64,) + proof.hashes[1:]),
    )
    assert not MerkleLog.verify_consistency(new_root, old_root, proof)
    assert not MerkleLog.verify_consistency(
        old_root,
        new_root,
        replace(proof, old_size=9),
    )


def test_empty_log_has_stable_root_and_no_inclusion_proof() -> None:
    log = MerkleLog()

    assert log.root() == EMPTY_ROOT
    with pytest.raises(IndexError):
        log.inclusion_proof(0)


@pytest.mark.parametrize("bad_size", [-1, 2, True, 1.5])
def test_invalid_historical_tree_size_is_rejected(bad_size: object) -> None:
    log = _log_with(1)
    with pytest.raises(ValueError):
        log.root(bad_size)  # type: ignore[arg-type]
