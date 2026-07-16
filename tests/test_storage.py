"""SQLite restart, atomicity, and concurrency tests."""

from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

import scenarios
from scenarios import (
    bootstrap_persistent,
    fresh_attestation,
    make_chain,
    run_scenario,
    verify,
)
from vec import crypto
from vec.storage import (
    SQLiteReplayGuard,
    SQLiteStateStore,
    SQLiteTransparencyLog,
    StaleStateEpochError,
    StorageIntegrityError,
)
from vec.verifier import NODE_TAMPER, REPLAY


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
    with store.transaction(write=True) as connection:
        connection.execute(
            "UPDATE active_session SET session_json = ? WHERE singleton = 1",
            (crypto.canonical(record),),
        )

    with pytest.raises(StorageIntegrityError):
        bootstrap_persistent(path)


def test_replay_claim_and_evidence_roll_back_as_one_unit(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _path(tmp_path)
    env = bootstrap_persistent(path)
    result = make_chain(env)
    monkeypatch.setattr(scenarios, "make_chain", lambda *args, **kwargs: result)
    assert env.store is not None
    with env.store.transaction(write=True) as connection:
        connection.execute(
            "CREATE TRIGGER fail_checkpoint BEFORE INSERT ON checkpoints "
            "BEGIN SELECT RAISE(ABORT, 'checkpoint failure'); END"
        )

    with pytest.raises(sqlite3.IntegrityError):
        run_scenario(env, 1)

    with env.store.transaction() as connection:
        counts = tuple(
            connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("replay_claims", "log_records", "checkpoints")
        )
    assert counts == (0, 0, 0)

    with env.store.transaction(write=True) as connection:
        connection.execute("DROP TRIGGER fail_checkpoint")
    outcome = run_scenario(env, 1)
    assert outcome.verdict.ok is True
    with env.store.transaction() as connection:
        counts = tuple(
            connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("replay_claims", "log_records", "checkpoints")
        )
    assert counts == (len(result.links), 1, 1)


def test_failed_incident_append_does_not_leave_partial_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env = bootstrap_persistent(_path(tmp_path))
    result = make_chain(env, transform=scenarios.tamper_payload)
    monkeypatch.setattr(scenarios, "make_chain", lambda *args, **kwargs: result)
    assert env.store is not None
    with env.store.transaction(write=True) as connection:
        connection.execute(
            "CREATE TRIGGER fail_checkpoint BEFORE INSERT ON checkpoints "
            "BEGIN SELECT RAISE(ABORT, 'checkpoint failure'); END"
        )

    with pytest.raises(sqlite3.IntegrityError):
        run_scenario(env, 2)
    with env.store.transaction() as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM replay_claims"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM log_records"
        ).fetchone()[0] == 0

    with env.store.transaction(write=True) as connection:
        connection.execute("DROP TRIGGER fail_checkpoint")
    outcome = run_scenario(env, 2)
    assert outcome.verdict.reason == NODE_TAMPER
    assert len(env.log) == 1


def test_two_workers_adopt_one_attestation_rotation(tmp_path: Path) -> None:
    path = _path(tmp_path)
    workers = [bootstrap_persistent(path), bootstrap_persistent(path)]
    original_id = workers[0].attested_session.bundle.session_id
    barrier = threading.Barrier(2)
    session_ids: list[str] = []
    errors: list[BaseException] = []

    def rotate(env: scenarios.Env) -> None:
        try:
            barrier.wait()
            refreshed = fresh_attestation(env, margin_seconds=10_000)
            session_ids.append(refreshed.bundle.session_id)
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=rotate, args=(env,)) for env in workers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert errors == []
    assert all(not thread.is_alive() for thread in threads)
    assert len(set(session_ids)) == 1
    assert session_ids[0] != original_id
    assert bootstrap_persistent(path).attested_session.bundle.session_id == session_ids[0]


def test_concurrent_empty_bootstrap_adopts_one_session(tmp_path: Path) -> None:
    path = _path(tmp_path)
    barrier = threading.Barrier(2)
    environments: list[scenarios.Env] = []
    errors: list[BaseException] = []

    def start_worker() -> None:
        try:
            barrier.wait()
            environments.append(bootstrap_persistent(path))
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=start_worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert errors == []
    assert all(not thread.is_alive() for thread in threads)
    assert len(environments) == 2
    assert len({
        env.attested_session.bundle.session_id for env in environments
    }) == 1


def test_historical_session_verifies_inflight_request_after_rotation(
    tmp_path: Path,
) -> None:
    path = _path(tmp_path)
    first = bootstrap_persistent(path)
    inflight = make_chain(first)
    second = bootstrap_persistent(path)
    rotated = fresh_attestation(second, margin_seconds=10_000)
    assert rotated.bundle.session_id != inflight.session_id

    restarted = bootstrap_persistent(path)
    verdict = verify(restarted, inflight)

    assert verdict.ok is True


def test_cas_loser_replaces_an_expired_active_session(tmp_path: Path) -> None:
    path = _path(tmp_path)
    stale_worker = bootstrap_persistent(path)
    controller = bootstrap_persistent(path)
    old = controller.attested_session
    expired = scenarios._issue_attested_session(
        controller.svc,
        controller.ids,
        old,
    )
    issued_at = old.bundle.tokens[0].issued_at + 0.000_001
    valid_until = issued_at + 0.000_001
    while time.time() <= valid_until:
        time.sleep(0.001)

    expired_tokens = []
    for token in expired.bundle.tokens:
        unsigned = replace(
            token,
            issued_at=issued_at,
            valid_until=valid_until,
            signature="",
        )
        expired_tokens.append(replace(
            unsigned,
            signature=crypto.sign(
                controller.svc._priv,
                crypto.canonical(unsigned.core()),
            ),
        ))
    expired = replace(
        expired,
        bundle=replace(expired.bundle, tokens=tuple(expired_tokens)),
    )
    assert controller.store is not None
    won, _ = controller.store.compare_and_swap_active_session(
        old.bundle.session_id,
        expired.to_record(),
    )
    assert won is True

    refreshed = fresh_attestation(stale_worker, margin_seconds=10_000)

    assert refreshed.bundle.session_id != expired.bundle.session_id
    assert refreshed.bundle.valid_until > time.time()
    assert bootstrap_persistent(path).attested_session == refreshed


def test_selective_active_session_rollback_fails_closed(tmp_path: Path) -> None:
    path = _path(tmp_path)
    env = bootstrap_persistent(path)
    old_record = env.attested_session.to_record()
    rotated = fresh_attestation(env, margin_seconds=10_000)
    assert rotated.bundle.session_id != old_record["bundle"]["session_id"]
    assert env.store is not None
    with env.store.transaction(write=True) as connection:
        connection.execute(
            "UPDATE active_session SET session_json = ? WHERE singleton = 1",
            (crypto.canonical(old_record),),
        )

    with pytest.raises(StorageIntegrityError, match="rolled back"):
        bootstrap_persistent(path)


def test_signed_sequence_detects_rollback_when_issue_times_are_equal(
    tmp_path: Path,
) -> None:
    path = _path(tmp_path)
    env = bootstrap_persistent(path)
    old = env.attested_session
    successor = scenarios._issue_attested_session(env.svc, env.ids, old)
    issued_at = old.bundle.tokens[0].issued_at
    valid_until = old.bundle.tokens[0].valid_until
    successor_tokens = []
    for token in successor.bundle.tokens:
        unsigned = replace(
            token,
            issued_at=issued_at,
            valid_until=valid_until,
            signature="",
        )
        successor_tokens.append(replace(
            unsigned,
            signature=crypto.sign(
                env.svc._priv,
                crypto.canonical(unsigned.core()),
            ),
        ))
    successor = replace(
        successor,
        bundle=replace(successor.bundle, tokens=tuple(successor_tokens)),
    )
    assert env.store is not None
    won, _ = env.store.compare_and_swap_active_session(
        old.bundle.session_id,
        successor.to_record(),
    )
    assert won is True
    assert bootstrap_persistent(path).attested_session == successor

    with env.store.transaction(write=True) as connection:
        connection.execute(
            "UPDATE active_session SET session_json = ? WHERE singleton = 1",
            (crypto.canonical(old.to_record()),),
        )
    with pytest.raises(StorageIntegrityError, match="rolled back"):
        bootstrap_persistent(path)


def test_reset_epoch_rejects_writes_from_old_environment(tmp_path: Path) -> None:
    path = _path(tmp_path)
    old = bootstrap_persistent(path)
    assert old.store is not None
    old.store.reset_all()
    replacement = bootstrap_persistent(path)

    with pytest.raises(StaleStateEpochError):
        old.log.append_and_checkpoint({"request_id": "stale"})

    assert run_scenario(replacement, 1).verdict.ok is True


def test_sqlite_snapshot_reads_records_and_checkpoints_in_one_transaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = _path(tmp_path)
    store = SQLiteStateStore(path)
    key = store.get_or_create_private_key("transparency-log")
    reader_log = SQLiteTransparencyLog(store, key)
    writer_log = SQLiteTransparencyLog(SQLiteStateStore(path), key)
    first = reader_log.append_and_checkpoint({"request_id": "r1"})
    records_read = threading.Event()
    continue_reader = threading.Event()
    original_records = SQLiteStateStore._records

    def gated_records(connection, log_id):
        records = original_records(connection, log_id)
        if threading.current_thread().name == "snapshot-reader":
            records_read.set()
            if not continue_reader.wait(timeout=5):
                raise TimeoutError("snapshot gate timed out")
        return records

    monkeypatch.setattr(
        SQLiteStateStore,
        "_records",
        staticmethod(gated_records),
    )
    snapshots = []
    errors: list[BaseException] = []

    def read_snapshot() -> None:
        try:
            snapshots.append(reader_log.snapshot())
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    thread = threading.Thread(target=read_snapshot, name="snapshot-reader")
    thread.start()
    assert records_read.wait(timeout=5)
    writer_log.append_and_checkpoint({"request_id": "r2"})
    continue_reader.set()
    thread.join(timeout=5)

    assert errors == []
    assert not thread.is_alive()
    assert snapshots[0].tree_size == 1
    assert snapshots[0].root == first.checkpoint.root
    assert snapshots[0].latest_checkpoint == first.checkpoint
    assert reader_log.snapshot().tree_size == 2
