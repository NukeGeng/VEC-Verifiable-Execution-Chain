"""
attestation.py — Phase 1: simulated attestation + session binding.

WORKFLOW: VEC_Workflow.md §4.

KEY IDEA (the bridge that connects "Device/Runtime Attestation" to per-request
proofs WITHOUT attesting every request):
  * Attest ONCE per session -> issue a signed attestation_token carrying a
    session_id and a code `measurement`.
  * EVERY request in that session embeds session_id in its signed links
    (already supported: Link.session_id).
  * The verifier checks the token once per session (not per request).

This module SIMULATES a TEE: the Attestation Service is just an Ed25519 signer.
No SGX/SEV hardware required — the *workflow* is real, only the hardware root of
trust is stubbed. This is an explicit demo scope decision (Design Doc §7).

>>> IMPLEMENT the bodies marked TODO. <<<
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import crypto


@dataclass
class AttestationToken:
    session_id: str
    node_id: str
    measurement: str      # hash of the node's expected code/runtime
    valid_until: float    # epoch seconds
    signature: str = ""   # Ed25519 over canonical(core) by the Attestation Service

    def core(self) -> dict[str, Any]:
        """The signed portion of the token (everything except `signature`)."""
        return {
            "session_id": self.session_id,
            "node_id": self.node_id,
            "measurement": self.measurement,
            "valid_until": self.valid_until,
        }


class AttestationService:
    """
    Simulated TEE attestation authority. Holds its own keypair; the verifier
    trusts its public key (distribute via Registry.register_public).
    """

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        expected_measurements: Optional[dict[str, str]] = None,
    ) -> None:
        self._priv = private_key
        # Golden code/runtime measurement per node (simulated TEE expected value,
        # workflow §4 step 2). Nodes registered here — via this argument or
        # register_measurement() — are STRICTLY checked from their very first
        # attestation, so a first-mover attacker cannot define the golden value.
        # Unregistered nodes fall back to trust-on-first-use (demo convenience).
        self._expected: dict[str, str] = dict(expected_measurements or {})

    def register_measurement(self, node_id: str, measurement: str) -> None:
        """Register the golden measurement the node's runtime must report."""
        self._expected[node_id] = measurement

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._priv.public_key()

    def attest(
        self,
        node_id: str,
        measurement: str,
        ttl_seconds: int = 3600,
    ) -> AttestationToken:
        """
        Attest a node ONCE per session (workflow §4 step 2-3).

        Simulates a TEE quote check, then issues a signed token that opens a new
        session; every request in that session binds to `session_id`.
        """
        # (simulated TEE) compare the measurement to the node's expected value.
        expected = self._expected.setdefault(node_id, measurement)
        if measurement != expected:
            raise ValueError(
                f"attestation refused: measurement mismatch for {node_id!r}"
            )

        token = AttestationToken(
            session_id=crypto.new_nonce(),
            node_id=node_id,
            measurement=measurement,
            valid_until=time.time() + ttl_seconds,
        )
        token.signature = crypto.sign(self._priv, crypto.canonical(token.core()))
        return token

    @staticmethod
    def verify(token: AttestationToken, service_pub: Ed25519PublicKey) -> bool:
        """
        Verify a token per session (workflow §4 verifier checks):
        signature valid under the Attestation Service key AND not yet expired.
        """
        return (
            crypto.verify(service_pub, crypto.canonical(token.core()), token.signature)
            and time.time() < token.valid_until
        )


# Helper used by the verifier (workflow §7 step 1):
def session_binding_ok(token: AttestationToken, session_id: str) -> bool:
    """True iff the token's session_id matches the session the links reference."""
    return token.session_id == session_id
