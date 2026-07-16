"""Simulated per-node attestation bound to a verifier-owned session challenge."""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import crypto


@dataclass(frozen=True, slots=True)
class AttestationClaim:
    """A node runtime claim submitted during one attestation ceremony."""

    node_id: str
    measurement: str
    public_key: Ed25519PublicKey


@dataclass(frozen=True, slots=True)
class AttestationToken:
    """Signed simulated-TEE statement for one node in one session."""

    session_id: str
    node_id: str
    measurement: str
    key_fingerprint: str
    challenge: str
    issued_at: float
    valid_until: float
    signature: str = ""

    def core(self) -> dict[str, Any]:
        """Return the canonicalizable signed portion of this token."""
        return {
            "session_id": self.session_id,
            "node_id": self.node_id,
            "measurement": self.measurement,
            "key_fingerprint": self.key_fingerprint,
            "challenge": self.challenge,
            "issued_at": self.issued_at,
            "valid_until": self.valid_until,
        }

    def to_record(self) -> dict[str, Any]:
        """Return a serializable token record."""
        return {**self.core(), "signature": self.signature}

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "AttestationToken":
        """Parse an untrusted persisted token for subsequent verification."""
        return cls(
            session_id=record["session_id"],
            node_id=record["node_id"],
            measurement=record["measurement"],
            key_fingerprint=record["key_fingerprint"],
            challenge=record["challenge"],
            issued_at=record["issued_at"],
            valid_until=record["valid_until"],
            signature=record["signature"],
        )


@dataclass(frozen=True, slots=True)
class AttestationBundle:
    """One attestation ceremony covering every node in a trusted route."""

    session_id: str
    challenge: str
    tokens: tuple[AttestationToken, ...]

    @property
    def valid_until(self) -> float:
        """Return the earliest token expiry, or zero for an empty bundle."""
        return min((token.valid_until for token in self.tokens), default=0.0)

    def to_record(self) -> dict[str, Any]:
        """Return a serializable bundle record."""
        return {
            "session_id": self.session_id,
            "challenge": self.challenge,
            "tokens": [token.to_record() for token in self.tokens],
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "AttestationBundle":
        """Parse an untrusted persisted bundle for subsequent verification."""
        return cls(
            session_id=record["session_id"],
            challenge=record["challenge"],
            tokens=tuple(
                AttestationToken.from_record(item) for item in record["tokens"]
            ),
        )


@dataclass(frozen=True, slots=True)
class AttestedSession:
    """Atomic verifier-owned challenge plus the service response to it."""

    expected_challenge: str
    bundle: AttestationBundle

    def to_record(self) -> dict[str, Any]:
        """Return the persistent verifier-owned challenge and signed response."""
        return {
            "expected_challenge": self.expected_challenge,
            "bundle": self.bundle.to_record(),
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "AttestedSession":
        """Parse persisted session state for subsequent semantic verification."""
        return cls(
            expected_challenge=record["expected_challenge"],
            bundle=AttestationBundle.from_record(record["bundle"]),
        )


class AttestationService:
    """Simulated TEE authority that signs measurement-checked node tokens."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        expected_measurements: Mapping[str, str] | None = None,
    ) -> None:
        self._priv = private_key
        self._expected = dict(expected_measurements or {})

    def register_measurement(self, node_id: str, measurement: str) -> None:
        """Register a golden measurement without allowing silent replacement."""
        if not node_id or not measurement:
            raise ValueError("node id and measurement must be non-empty")
        existing = self._expected.get(node_id)
        if existing is not None and existing != measurement:
            raise ValueError(f"golden measurement already registered for {node_id!r}")
        self._expected[node_id] = measurement

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._priv.public_key()

    def attest_bundle(
        self,
        claims: tuple[AttestationClaim, ...],
        *,
        challenge: str,
        ttl_seconds: int = 3600,
    ) -> AttestationBundle:
        """Validate every claim, then issue one all-node session bundle."""
        if not challenge:
            raise ValueError("attestation challenge must be non-empty")
        if type(ttl_seconds) is not int or ttl_seconds <= 0:
            raise ValueError("attestation TTL must be a positive integer")
        if not claims:
            raise ValueError("attestation requires at least one node claim")

        node_ids = [claim.node_id for claim in claims]
        if any(not node_id for node_id in node_ids):
            raise ValueError("attestation node ids must be non-empty")
        if len(set(node_ids)) != len(node_ids):
            raise ValueError("attestation claims contain duplicate nodes")

        # Validate the whole ceremony before creating any signed output.
        for claim in claims:
            expected = self._expected.get(claim.node_id)
            if expected is None:
                raise ValueError(
                    f"no golden measurement registered for {claim.node_id!r}"
                )
            if claim.measurement != expected:
                raise ValueError(
                    f"attestation refused: measurement mismatch for {claim.node_id!r}"
                )

        session_id = crypto.new_nonce()
        issued_at = time.time()
        valid_until = issued_at + ttl_seconds
        tokens: list[AttestationToken] = []
        for claim in claims:
            unsigned = AttestationToken(
                session_id=session_id,
                node_id=claim.node_id,
                measurement=claim.measurement,
                key_fingerprint=crypto.public_key_id(claim.public_key),
                challenge=challenge,
                issued_at=issued_at,
                valid_until=valid_until,
            )
            signature = crypto.sign(self._priv, crypto.canonical(unsigned.core()))
            tokens.append(replace(unsigned, signature=signature))

        return AttestationBundle(
            session_id=session_id,
            challenge=challenge,
            tokens=tuple(tokens),
        )

    @staticmethod
    def verify_token(
        token: AttestationToken,
        service_pub: Ed25519PublicKey,
        *,
        now: float | None = None,
    ) -> bool:
        """Fail closed unless token shape, lifetime, and signature all verify."""
        try:
            checked_at = time.time() if now is None else now
            structurally_valid = (
                bool(token.session_id)
                and bool(token.node_id)
                and bool(token.measurement)
                and bool(token.challenge)
                and len(token.key_fingerprint) == 64
                and token.valid_until > token.issued_at
                and token.issued_at <= checked_at < token.valid_until
            )
        except (TypeError, ValueError):
            return False
        return structurally_valid and crypto.verify(
            service_pub,
            crypto.canonical(token.core()),
            token.signature,
        )

    # Compatibility alias for callers that verified individual tokens before
    # per-node bundles were introduced.
    verify = verify_token


def session_binding_ok(
    attestation: AttestationBundle | AttestationToken,
    session_id: str,
) -> bool:
    """Return whether a link session matches the signed attestation session."""
    return attestation.session_id == session_id
