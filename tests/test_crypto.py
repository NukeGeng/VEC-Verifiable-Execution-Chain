"""
test_crypto.py — cryptographic primitives (frozen module).

Non-repudiation rests on these: a valid signature must bind exactly one key to
exactly one byte string, and canonical serialization must be deterministic.
"""

from __future__ import annotations

from vec import crypto


def test_sign_verify_roundtrip() -> None:
    """A signature verifies under the matching public key."""
    priv, pub = crypto.generate_keypair()
    data = b"transfer 100 to alice"

    sig = crypto.sign(priv, data)
    assert crypto.verify(pub, data, sig) is True


def test_verify_fails_under_wrong_key() -> None:
    """A signature does not verify under a different key."""
    priv, _ = crypto.generate_keypair()
    _, other_pub = crypto.generate_keypair()
    sig = crypto.sign(priv, b"data")

    assert crypto.verify(other_pub, b"data", sig) is False


def test_verify_fails_on_modified_data() -> None:
    """Flipping a single byte of the signed data breaks verification."""
    priv, pub = crypto.generate_keypair()
    sig = crypto.sign(priv, b"amount=100")

    assert crypto.verify(pub, b"amount=200", sig) is False


def test_verify_never_raises_on_garbage() -> None:
    """verify returns False (not raises) for a malformed signature."""
    _, pub = crypto.generate_keypair()
    assert crypto.verify(pub, b"data", "not-hex") is False
    assert crypto.verify(pub, b"data", "abcd") is False


def test_canonical_is_key_order_independent() -> None:
    """The same logical object serializes to identical bytes regardless of order."""
    a = {"amount": 100, "to": "alice", "action": "transfer"}
    b = {"action": "transfer", "to": "alice", "amount": 100}

    assert crypto.canonical(a) == crypto.canonical(b)
    assert crypto.hash_payload(a) == crypto.hash_payload(b)


def test_nonce_is_fresh() -> None:
    """Nonces are unique per call (anti-replay freshness)."""
    assert crypto.new_nonce() != crypto.new_nonce()
