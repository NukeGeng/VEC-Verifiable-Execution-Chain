"""
test_scenarios.py — the shared scenario engine (used by BOTH demo.py and
web/server.py, so this suite is what guarantees the CLI and the web UI agree).
"""

from __future__ import annotations

import threading
import time
from dataclasses import replace

import scenarios
from scenarios import bootstrap, fresh_attestation, make_chain, run_scenario, verify
from vec.merkle import MerkleLog
from vec.verifier import (
    BAD_SESSION,
    FORGED,
    LOG_TAMPER,
    NODE_TAMPER,
    TAMPER_HOP,
)

EXPECTED = {
    2: (NODE_TAMPER, "middle"),
    3: (TAMPER_HOP, "middle->backend"),
    4: (FORGED, "evil"),
    5: (LOG_TAMPER, "log-operator"),
}


def test_scenario_1_honest_passes_and_checkpoints() -> None:
    env = bootstrap()
    outcome = run_scenario(env, 1)

    assert outcome.verdict.ok is True
    assert outcome.anomaly is None
    # The envelope was logged and anchored under a signed checkpoint.
    assert env.checkpoint is not None
    assert env.checkpoint.root == env.log.current_root()


def test_fail_scenarios_reason_and_culprit() -> None:
    for n, (reason, culprit) in EXPECTED.items():
        env = bootstrap()
        outcome = run_scenario(env, n)
        assert outcome.verdict.ok is False, f"scenario {n}"
        assert outcome.verdict.reason == reason, f"scenario {n}"
        assert outcome.verdict.culprit == culprit, f"scenario {n}"
        # Every failure leaves a signed anomaly in the SHARED log.
        assert outcome.anomaly is not None
        assert env.checkpoint is not None


def test_scenario_2_culprit_nodes_only_middle() -> None:
    """Definition of done: scenario 2 fingers exactly 'middle'."""
    env = bootstrap()
    outcome = run_scenario(env, 2)
    assert outcome.verdict.culprit_nodes == ["middle"]


def test_scenario_5_does_not_corrupt_shared_log() -> None:
    """The tampering demo runs on a scratch log; the shared log stays anchored."""
    env = bootstrap()
    run_scenario(env, 1)  # an honest envelope first
    root_demo_free = env.log.current_root()

    outcome = run_scenario(env, 5)

    d = outcome.log_demo
    assert d is not None
    assert d["tampered"] is True
    assert d["proof_valid_before"] is True
    assert d["recomputed_root"] != d["published_root"]
    # Shared log grew only by the anomaly event — no leaf was rewritten.
    assert env.log.current_root() == env.checkpoint.root
    assert env.log.current_root() != root_demo_free  # anomaly appended
    record = env.log.get_record(0)
    proof = env.log.inclusion_proof(0, env.checkpoint.tree_size)
    assert MerkleLog.verify_inclusion(record, proof, env.checkpoint.root)


def test_scenarios_share_one_session_without_false_replay() -> None:
    """Back-to-back scenario runs in ONE env never false-positive as REPLAY."""
    env = bootstrap()
    for n in (1, 1, 2, 1):  # repeated honest requests + an attack
        outcome = run_scenario(env, n)
        if n == 1:
            assert outcome.verdict.ok is True, "honest rerun flagged as replay"


def test_rotation_does_not_break_an_inflight_request() -> None:
    env = bootstrap()
    inflight = make_chain(env)

    rotated = fresh_attestation(env, margin_seconds=10_000)
    verdict = verify(env, inflight)

    assert rotated.bundle.session_id != inflight.session_id
    assert verdict.ok is True


def test_unknown_result_session_never_falls_back_to_active() -> None:
    env = bootstrap()
    result = make_chain(env)
    result.session_id = "unknown-session"

    verdict = verify(env, result)

    assert verdict.ok is False
    assert verdict.reason == BAD_SESSION


def test_concurrent_refresh_publishes_one_session(
    monkeypatch,
) -> None:
    env = bootstrap()
    current = env.attested_session
    near_expiry = replace(
        current,
        bundle=replace(
            current.bundle,
            tokens=tuple(
                replace(token, valid_until=time.time() + 30.0)
                for token in current.bundle.tokens
            ),
        ),
    )
    env.attested_session = near_expiry
    env._attested_sessions[current.bundle.session_id] = near_expiry

    original_issue = scenarios._issue_attested_session
    issue_count = 0

    def counted_issue(*args, **kwargs):
        nonlocal issue_count
        issue_count += 1
        return original_issue(*args, **kwargs)

    monkeypatch.setattr(scenarios, "_issue_attested_session", counted_issue)
    barrier = threading.Barrier(2)
    session_ids: list[str] = []
    errors: list[BaseException] = []

    def refresh() -> None:
        try:
            barrier.wait()
            session_ids.append(fresh_attestation(env).bundle.session_id)
        except BaseException as exc:  # pragma: no cover - asserted below
            errors.append(exc)

    threads = [threading.Thread(target=refresh) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert errors == []
    assert all(not thread.is_alive() for thread in threads)
    assert issue_count == 1
    assert len(set(session_ids)) == 1
