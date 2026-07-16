"""SQLite restart, atomicity, and concurrency tests."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from scenarios import bootstrap_persistent, make_chain, run_scenario, verify
from vec import crypto
from vec.storage import (
    SQLiteReplayGuard,
    SQLiteStateStore,
    SQLiteTransparencyLog,
    StorageIntegrityError,
)
from vec.verifier import REPLAY


def _path(tmp_path: Path) -> str:
    return str(tmp_path / "vec.sqlite3")


def test_persistent_bootstrap_keeps_keys_session_log_and_checkpoint(
    tmp_path: Path,
) -> None:
    path = _path(tmp_path)
    first = bootstrap_persistent(path)
    fingerprints = {
        name: crypto.public_key_id(identity.public_key)
        for name, identity in first.ids.items()
    }
    session_id = first.attested_session.bundle.session_id
    outcome = run_scenario(first, 1)
    checkpoint = first.checkpoint

    second = bootstrap_persistent(path)

    assert outcome.verdict.ok is True
    assert {
        name: crypto.public_key_id(identity.public_key)
        for name, identity in second.ids.items()
    } == fingerprints
    assert second.attested_session.bundle.session_id == session_id
    assert len(second.log) == 1
    assert second.log.get_record(0)["request_id"]
    assert second.log.latest_checkpoint == checkpoint


def test_replay_claim_survives_restart(tmp_path: Path) -> None:
    path = _path(tmp_path)
    first = bootstrap_persistent(path)
    result = make_chain(first)
    assert verify(first, result).ok is True

    second = bootstrap_persistent(path)
    replayed = verify(second, result)

    assert replayed.ok is False
    assert replayed.reason == REPLAY
    assert replayed.culprit == "client"


def test_conflict_late_in_chain_does_not_partially_claim_prefix(
    tmp_path: Path,
) -> None:
    env = bootstrap_persistent(_path(tmp_path))
    result = make_chain(env)
    guard = env.guard
    assert isinstance(guard, SQLiteReplayGuard)
    assert guard.check_and_record_chain(result.request_id, [result.links[1]]) is None

    conflict = guard.check_and_record_chain(result.request_id, result.links)

    assert conflict is result.links[1]
    assert guard.check_and_record_chain(
        result.request_id,
        [result.links[0]],
    ) is None


def test_two_guards_atomically_claim_same_chain_once(tmp_path: Path) -> None:
    path = _path(tmp_path)
    env = bootstrap_persistent(path)
    result = make_chain(env)
    guards = [
        SQLiteReplayGuard(SQLiteStateStore(path)),
        SQLiteReplayGuard(SQLiteStateStore(path)),
    ]
    barrier = threading.Barrier(2)
    outcomes = []

    def claim(guard: SQLiteReplayGuard) -> None:
        barrier.wait()
        outcomes.append(
            guard.check_and_record_chain(result.request_id, result.links)
        )

    threads = [threading.Thread(target=claim, args=(guard,)) for guard in guards]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sum(outcome is None for outcome in outcomes) == 1
    assert sum(outcome is result.links[0] for outcome in outcomes) == 1


def test_two_log_instances_append_without_lost_updates(tmp_path: Path) -> None:
    store = SQLiteStateStore(_path(tmp_path))
    log_key = store.get_or_create_private_key("transparency-log")
    logs = [
        SQLiteTransparencyLog(store, log_key),
        SQLiteTransparencyLog(SQLiteStateStore(store.path), log_key),
    ]
    barrier = threading.Barrier(2)
    indices = []

    def append(log: SQLiteTransparencyLog, request_id: str) -> None:
        barrier.wait()
        indices.append(log.append_and_checkpoint({"request_id": request_id}).index)

    threads = [
        threading.Thread(target=append, args=(logs[0], "r1")),
        threading.Thread(target=append, args=(logs[1], "r2")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert sorted(indices) == [0, 1]
    assert len(logs[0]) == 2
    assert logs[0].latest_checkpoint.tree_size == 2
    assert {record["request_id"] for record in logs[0].iter_records()} == {
        "r1",
        "r2",
    }


def test_record_and_checkpoint_insert_roll_back_together(tmp_path: Path) -> None:
    store = SQLiteStateStore(_path(tmp_path))
    key = store.get_or_create_private_key("transparency-log")
    log = SQLiteTransparencyLog(store, key)
    with store.transaction(write=True) as connection:
        connection.execute(
            "CREATE TRIGGER fail_checkpoint BEFORE INSERT ON checkpoints "
            "BEGIN SELECT RAISE(ABORT, 'checkpoint failure'); END"
        )

    with pytest.raises(sqlite3.IntegrityError):
        log.append_and_checkpoint({"request_id": "r1"})

    assert len(log) == 0
    assert log.latest_checkpoint is None


def test_persistent_record_is_an_immutable_snapshot(tmp_path: Path) -> None:
    store = SQLiteStateStore(_path(tmp_path))
    key = store.get_or_create_private_key("transparency-log")
    log = SQLiteTransparencyLog(store, key)
    record = {"nested": {"amount": 100}}
    receipt = log.append_and_checkpoint(record)

    record["nested"]["amount"] = 999
    returned = log.get_record(0)
    returned["nested"]["amount"] = 777

    assert log.get_record(0) == {"nested": {"amount": 100}}
    assert log.current_root() == receipt.checkpoint.root


def test_corrupted_persistent_checkpoint_fails_closed(tmp_path: Path) -> None:
    path = _path(tmp_path)
    env = bootstrap_persistent(path)
    run_scenario(env, 1)
    store = SQLiteStateStore(path)
    with store.transaction(write=True) as connection:
        connection.execute(
            "UPDATE checkpoints SET checkpoint_json = ?",
            (b"{}",),
        )

    with pytest.raises(StorageIntegrityError):
        bootstrap_persistent(path)


def test_non_blob_persistent_record_fails_closed(tmp_path: Path) -> None:
    path = _path(tmp_path)
    env = bootstrap_persistent(path)
    run_scenario(env, 1)
    store = SQLiteStateStore(path)
    with store.transaction(write=True) as connection:
        connection.execute("UPDATE log_records SET record_json = 7")

    with pytest.raises(StorageIntegrityError):
        bootstrap_persistent(path)


def test_malformed_persistent_session_signature_fails_closed(
    tmp_path: Path,
) -> None:
    path = _path(tmp_path)
    store = SQLiteStateStore(path)
    bootstrap_persistent(path)
    record = store.load_active_session()
    assert record is not None
    record["bundle"]["tokens"][0]["signature"] = 7
    store.save_active_session(record)

    with pytest.raises(StorageIntegrityError):
        bootstrap_persistent(path)
