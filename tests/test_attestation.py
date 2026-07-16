"""Per-node simulated attestation and verifier-owned session binding."""

from __future__ import annotations

from dataclasses import replace

import pytest

from vec import crypto
from vec.attestation import (
    AttestationBundle,
    AttestationClaim,
    AttestationService,
    session_binding_ok,
)
from vec.chain import Identity

NODES = ("client", "middle", "backend")
MEASUREMENT = "golden"


def _identities() -> dict[str, Identity]:
    return {name: Identity.create(name) for name in NODES}


def _service() -> AttestationService:
    priv, _ = crypto.generate_keypair()
    return AttestationService(
        priv,
        expected_measurements={name: MEASUREMENT for name in NODES},
    )


def _claims(ids: dict[str, Identity]) -> tuple[AttestationClaim, ...]:
    return tuple(
        AttestationClaim(name, MEASUREMENT, ids[name].public_key)
        for name in NODES
    )


def _bundle(
    svc: AttestationService,
    ids: dict[str, Identity],
    *,
    challenge: str = "verifier-challenge",
) -> AttestationBundle:
    return svc.attest_bundle(_claims(ids), challenge=challenge)


def test_bundle_covers_every_node_under_one_session() -> None:
    ids = _identities()
    svc = _service()
    bundle = _bundle(svc, ids)

    assert tuple(token.node_id for token in bundle.tokens) == NODES
    assert bundle.challenge == "verifier-challenge"
    assert all(token.session_id == bundle.session_id for token in bundle.tokens)
    assert all(token.challenge == bundle.challenge for token in bundle.tokens)
    assert all(token.valid_until == bundle.valid_until for token in bundle.tokens)
    assert all(
        AttestationService.verify_token(token, svc.public_key)
        for token in bundle.tokens
    )
    assert all(
        token.key_fingerprint == crypto.public_key_id(ids[token.node_id].public_key)
        for token in bundle.tokens
    )


def test_expired_token_fails_verification() -> None:
    ids = _identities()
    svc = _service()
    token = _bundle(svc, ids).tokens[0]

    assert AttestationService.verify_token(
        token,
        svc.public_key,
        now=token.valid_until,
    ) is False


def test_session_binding_uses_bundle_session() -> None:
    ids = _identities()
    bundle = _bundle(_service(), ids)

    assert session_binding_ok(bundle, bundle.session_id) is True
    assert session_binding_ok(bundle, "different-session") is False


def test_verify_fails_under_wrong_service_key() -> None:
    ids = _identities()
    svc = _service()
    other = _service()
    token = _bundle(svc, ids).tokens[0]

    assert AttestationService.verify_token(token, other.public_key) is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("node_id", "evil"),
        ("session_id", "other-session"),
        ("measurement", "tampered"),
        ("key_fingerprint", "0" * 64),
        ("challenge", "other-challenge"),
        ("valid_until", 9_999_999_999.0),
    ],
)
def test_modifying_any_signed_token_field_fails(
    field: str,
    value: object,
) -> None:
    ids = _identities()
    svc = _service()
    token = _bundle(svc, ids).tokens[0]
    modified = replace(token, **{field: value})

    assert AttestationService.verify_token(modified, svc.public_key) is False


def test_measurement_mismatch_refuses_whole_ceremony() -> None:
    ids = _identities()
    svc = _service()
    claims = list(_claims(ids))
    claims[1] = replace(claims[1], measurement="tampered")

    with pytest.raises(ValueError, match="measurement mismatch"):
        svc.attest_bundle(tuple(claims), challenge="challenge")


def test_missing_golden_measurement_is_not_tofu() -> None:
    ids = _identities()
    priv, _ = crypto.generate_keypair()
    svc = AttestationService(priv)

    with pytest.raises(ValueError, match="no golden measurement"):
        svc.attest_bundle(_claims(ids), challenge="challenge")


def test_register_measurement_cannot_replace_golden_value() -> None:
    priv, _ = crypto.generate_keypair()
    svc = AttestationService(priv)
    svc.register_measurement("middle", "golden")
    svc.register_measurement("middle", "golden")

    with pytest.raises(ValueError, match="already registered"):
        svc.register_measurement("middle", "evil")


def test_duplicate_claims_are_refused() -> None:
    ids = _identities()
    svc = _service()
    claim = _claims(ids)[0]

    with pytest.raises(ValueError, match="duplicate"):
        svc.attest_bundle((claim, claim), challenge="challenge")


@pytest.mark.parametrize(
    ("challenge", "ttl"),
    [("", 3600), ("challenge", 0), ("challenge", -1), ("challenge", True)],
)
def test_invalid_ceremony_parameters_are_refused(
    challenge: str,
    ttl: object,
) -> None:
    ids = _identities()
    svc = _service()

    with pytest.raises(ValueError):
        svc.attest_bundle(
            _claims(ids),
            challenge=challenge,
            ttl_seconds=ttl,  # type: ignore[arg-type]
        )
