"""
incident.py — Phase 5: incident response loop.

WORKFLOW: VEC_Workflow.md §8.
When a Verdict fails, the system must (1) record a SIGNED anomaly event into the
transparency log so the detection itself is non-repudiable, (2) raise an alert,
and (3) enforce the action from the decision table.

>>> IMPLEMENT the bodies marked TODO. <<<
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import crypto
from .log_service import TransparencyLog
from .verifier import Verdict

# Action per failure code (workflow §8.1)
ACTIONS = {
    "BAD_SESSION": "reject + require re-attest",
    "FORGED": "block + high alert",
    "CHAIN_BROKEN": "block + alert",
    "TAMPER_HOP": "quarantine hop + investigate both ends",
    "NODE_TAMPER": "block + flag node (signature = proof)",
    "REPLAY": "drop silently + count",
    "LOG_TAMPER": "CRITICAL: log operator compromised",
}


@dataclass
class AnomalyEvent:
    request_id: str
    reason: str
    culprit: Optional[str]
    evidence: list[dict[str, Any]]
    time: float
    signature: str = ""

    def core(self) -> dict[str, Any]:
        """The signed portion of the event (everything except signature)."""
        return {
            "request_id": self.request_id,
            "reason": self.reason,
            "culprit": self.culprit,
            "evidence": self.evidence,
            "time": self.time,
        }

    def to_record(self) -> dict[str, Any]:
        """
        Serializable form appended to the transparency log. The explicit "type"
        tag lets downstream log readers pick out anomaly events without
        duck-typing on field names shared with other record kinds.
        """
        return {**self.core(), "signature": self.signature, "type": "anomaly"}


def build_anomaly_event(
    verdict: Verdict,
    verifier_key: Ed25519PrivateKey,
) -> AnomalyEvent:
    """Create signed incident evidence without causing external side effects."""
    event = AnomalyEvent(
        request_id=verdict.request_id,
        reason=verdict.reason,
        culprit=verdict.culprit,
        evidence=verdict.evidence,
        time=time.time(),
    )
    event.signature = crypto.sign(verifier_key, crypto.canonical(event.core()))
    return event


def emit_alert(event: AnomalyEvent, alert: Callable[[str], None]) -> None:
    """Emit an alert only after its signed evidence has committed."""
    action = ACTIONS.get(event.reason, "investigate")
    alert(f"[{event.reason}] culprit={event.culprit} -> {action}")


def handle_failure(
    verdict: Verdict,
    verifier_key: Ed25519PrivateKey,
    log: TransparencyLog,
    alert: Optional[Callable[[str], None]] = None,
) -> AnomalyEvent:
    """
    Run the incident-response loop for a failed verdict (workflow §8.2).

    The signed AnomalyEvent is appended to the log so the *detection itself* is
    non-repudiable. Enforcement (block/drop) is left to the caller per ACTIONS.
    """
    event = build_anomaly_event(verdict, verifier_key)
    log.append_and_checkpoint(event.to_record())

    if alert:
        emit_alert(event, alert)

    return event
