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
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


@dataclass
class AttestationToken:
    session_id: str
    node_id: str
    measurement: str      # hash of the node's expected code/runtime
    valid_until: float    # epoch seconds
    signature: str = ""   # Ed25519 over canonical(core) by the Attestation Service

    def core(self) -> dict[str, Any]:
        """TODO: return signed fields (everything except `signature`)."""
        raise NotImplementedError


class AttestationService:
    """
    Simulated TEE attestation authority. Holds its own keypair; the verifier
    trusts its public key (distribute via Registry.register_public).
    """

    def __init__(self, private_key: Ed25519PrivateKey) -> None:
        self._priv = private_key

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
        TODO (workflow §4 step 2-3):
          * (simulate) compare `measurement` to the expected value for node_id.
          * build an AttestationToken with a fresh session_id and valid_until.
          * sign canonical(token.core()) with self._priv and attach signature.
          * return the token.
        """
        raise NotImplementedError

    @staticmethod
    def verify(token: AttestationToken, service_pub: Ed25519PublicKey) -> bool:
        """
        TODO (workflow §4 verifier checks):
          * signature valid under service_pub
          * time.time() < token.valid_until
        Return True/False.
        """
        raise NotImplementedError


# Helper used by the verifier (workflow §7 step 1):
def session_binding_ok(token: AttestationToken, session_id: str) -> bool:
    """TODO: True iff token.session_id == session_id (and any extra policy)."""
    raise NotImplementedError
