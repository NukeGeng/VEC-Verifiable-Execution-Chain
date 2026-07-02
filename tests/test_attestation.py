"""
test_attestation.py — Phase 1: simulated TEE token + session binding.

Covers VEC_Workflow.md §4: attest ONCE per session, issue a signed token, and
bind every request in the session to its session_id.
"""

from __future__ import annotations

import time

import pytest

from vec import crypto
from vec.attestation import AttestationService, session_binding_ok


def _service() -> AttestationService:
    priv, _ = crypto.generate_keypair()
    return AttestationService(priv)


def test_attest_then_verify_ok() -> None:
    """A freshly attested token verifies under the service public key."""
    svc = _service()
    token = svc.attest("client", measurement="m")

    assert AttestationService.verify(token, svc.public_key) is True
    assert token.session_id  # a fresh session id was issued
    assert token.node_id == "client"


def test_expired_token_fails_verification() -> None:
    """A token whose valid_until is in the past must not verify."""
    svc = _service()
    token = svc.attest("client", measurement="m")

    token.valid_until = time.time() - 1  # move expiry into the past
    # signature is still cryptographically valid over the (old) core, but expired
    assert AttestationService.verify(token, svc.public_key) is False


def test_session_binding() -> None:
    """Binding holds only for the token's own session_id."""
    svc = _service()
    token = svc.attest("client", measurement="m")

    assert session_binding_ok(token, token.session_id) is True
    assert session_binding_ok(token, "different-session") is False


def test_verify_fails_under_wrong_service_key() -> None:
    """A token signed by one service does not verify under another's key."""
    svc = _service()
    other = _service()
    token = svc.attest("client", measurement="m")

    assert AttestationService.verify(token, other.public_key) is False


def test_measurement_mismatch_is_refused() -> None:
    """Re-attesting a node with a different measurement is refused (runtime swap)."""
    svc = _service()
    svc.attest("client", measurement="m")

    with pytest.raises(ValueError):
        svc.attest("client", measurement="tampered")


def test_registered_golden_measurement_refuses_first_mover() -> None:
    """A pre-registered golden value rejects a bad measurement on the FIRST attest."""
    priv, _ = crypto.generate_keypair()
    svc = AttestationService(priv, expected_measurements={"client": "golden"})

    with pytest.raises(ValueError):
        svc.attest("client", measurement="evil")  # first attest, still refused

    token = svc.attest("client", measurement="golden")
    assert AttestationService.verify(token, svc.public_key) is True


def test_register_measurement_after_construction() -> None:
    """register_measurement() pins the golden value just like the constructor."""
    svc = _service()
    svc.register_measurement("middle", "golden")

    with pytest.raises(ValueError):
        svc.attest("middle", measurement="not-golden")
