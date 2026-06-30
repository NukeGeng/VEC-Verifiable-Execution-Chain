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
        """TODO: signed fields (everything except signature)."""
        raise NotImplementedError


def handle_failure(
    verdict: Verdict,
    verifier_key: Ed25519PrivateKey,
    log: TransparencyLog,
    alert: Optional[Callable[[str], None]] = None,
) -> AnomalyEvent:
    """
    TODO (workflow §8.2):
      1. build AnomalyEvent from the verdict (reason, culprit, evidence, now).
      2. sign canonical(event.core()) with verifier_key.
      3. log.append_record(event-as-record)   # detection is itself auditable
      4. if alert: alert(f"[{verdict.reason}] culprit={verdict.culprit} -> {ACTIONS[...]}")
      5. return the event. (Enforcement = caller blocks/drops per ACTIONS.)
    """
    raise NotImplementedError
