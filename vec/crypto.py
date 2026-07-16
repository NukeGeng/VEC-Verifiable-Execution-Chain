"""
crypto.py — Cryptographic primitives for VEC.

Design choices (and WHY they matter for the threat model):

* Ed25519 (asymmetric signatures), NOT HMAC.
  Non-repudiation REQUIRES asymmetric crypto: with HMAC the verifier shares the
  secret key, so the verifier could forge any node's "proof" — that destroys the
  whole point ("node nao sua"). With Ed25519, only the holder of a node's PRIVATE
  key can produce a valid signature, so a valid signature is binding evidence
  that *that specific node* signed *that specific statement*.

* SHA-256 for content/link digests.

* Canonical JSON serialization for anything we sign.
  Two parties must serialize the same logical object to the exact same bytes,
  otherwise signatures won't verify. sort_keys + compact separators guarantees this.
"""

from __future__ import annotations

import hashlib
import json
import os
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


# --------------------------------------------------------------------------- #
# Hashing & serialization
# --------------------------------------------------------------------------- #

def sha256_hex(data: bytes) -> str:
    """Return the hex SHA-256 digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical(obj: Any) -> bytes:
    """
    Deterministically serialize a JSON-compatible object to bytes.

    Determinism is essential: the signer and every verifier must produce the
    exact same byte string for the same logical object, or signatures break.
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def hash_payload(payload: Any) -> str:
    """Hash an application payload (a dict/str/etc.) via its canonical form."""
    return sha256_hex(canonical(payload))


def new_nonce() -> str:
    """A fresh random nonce (anti-replay). 16 bytes of OS randomness, hex-encoded."""
    return os.urandom(16).hex()


# --------------------------------------------------------------------------- #
# Keys & signatures (Ed25519)
# --------------------------------------------------------------------------- #

def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    return priv, priv.public_key()


def public_key_id(pub: Ed25519PublicKey) -> str:
    """
    A short, stable identifier for a public key (its raw bytes, hex-encoded).
    Acts like a key fingerprint used to look keys up in the registry.
    """
    raw = pub.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return raw.hex()


def private_key_bytes(priv: Ed25519PrivateKey) -> bytes:
    """Serialize an Ed25519 private key in its 32-byte raw form."""
    return priv.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def load_private_key(raw: bytes) -> Ed25519PrivateKey:
    """Load a raw 32-byte Ed25519 private key."""
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_key_bytes(pub: Ed25519PublicKey) -> bytes:
    """Serialize an Ed25519 public key in raw form."""
    return pub.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )


def load_public_key(raw: bytes) -> Ed25519PublicKey:
    """Load a raw 32-byte Ed25519 public key."""
    return Ed25519PublicKey.from_public_bytes(raw)


def sign(priv: Ed25519PrivateKey, data: bytes) -> str:
    """Sign raw bytes, return hex signature."""
    return priv.sign(data).hex()


def verify(pub: Ed25519PublicKey, data: bytes, signature_hex: str) -> bool:
    """Verify a hex signature over raw bytes. Returns True/False (never raises)."""
    try:
        pub.verify(bytes.fromhex(signature_hex), data)
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False
