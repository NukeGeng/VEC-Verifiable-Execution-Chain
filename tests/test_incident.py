"""
test_incident.py — Phase 5: signed anomaly events + response loop.

Covers VEC_Workflow.md §8 and threat T6: the detection itself is recorded,
signed, and non-repudiable in the transparency log.
"""

from __future__ import annotations

from vec import crypto
from vec.incident import ACTIONS, handle_failure
from vec.log_service import TransparencyLog
from vec.merkle import MerkleLog
from vec.verifier import NODE_TAMPER, Verdict


def _fail_verdict() -> Verdict:
    return Verdict(
        request_id="req-1",
        ok=False,
        reason=NODE_TAMPER,
        culprit="middle",
        evidence=[{"node_id": "middle", "input_hash": "aa", "output_hash": "bb"}],
    )


def test_anomaly_event_is_signed() -> None:
    """The verifier's conclusion is signed and verifies under its public key."""
    verifier_priv, verifier_pub = crypto.generate_keypair()
    log_priv, _ = crypto.generate_keypair()
    log = TransparencyLog(log_priv)

    event = handle_failure(_fail_verdict(), verifier_priv, log)

    assert event.reason == NODE_TAMPER
    assert event.culprit == "middle"
    assert crypto.verify(
        verifier_pub, crypto.canonical(event.core()), event.signature
    ) is True


def test_anomaly_event_is_appended_to_log() -> None:
    """The signed event lands in the log with a valid inclusion proof."""
    verifier_priv, _ = crypto.generate_keypair()
    log_priv, _ = crypto.generate_keypair()
    log = TransparencyLog(log_priv)

    event = handle_failure(_fail_verdict(), verifier_priv, log)

    assert len(log.tree) == 1
    proof = log.tree.inclusion_proof(0)
    assert MerkleLog.verify_inclusion(
        event.to_record(), proof, log.current_root()
    ) is True


def test_alert_carries_reason_culprit_action() -> None:
    """The alert message names the reason, culprit, and enforcement action."""
    verifier_priv, _ = crypto.generate_keypair()
    log_priv, _ = crypto.generate_keypair()
    log = TransparencyLog(log_priv)

    alerts: list[str] = []
    handle_failure(_fail_verdict(), verifier_priv, log, alert=alerts.append)

    assert len(alerts) == 1
    assert NODE_TAMPER in alerts[0]
    assert "middle" in alerts[0]
    assert ACTIONS[NODE_TAMPER] in alerts[0]
