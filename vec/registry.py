"""
registry.py — Phase 0 (Bootstrap): public-key registry / PKI.

WORKFLOW: VEC_Workflow.md §3.
The verifier only trusts links signed by keys registered here. An unknown
node_id (not in the registry) must be treated as suspect.

>>> IMPLEMENT the bodies marked TODO. Signatures/contract are fixed. <<<
"""

from __future__ import annotations

from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .chain import Identity


class Registry:
    """node_id -> Ed25519 public key."""

    def __init__(self) -> None:
        self._keys: dict[str, Ed25519PublicKey] = {}

    def register(self, identity: Identity) -> None:
        """Store identity.public_key under identity.name."""
        self._keys[identity.name] = identity.public_key

    def register_public(self, node_id: str, pub: Ed25519PublicKey) -> None:
        """Store a bare public key (e.g. for the Attestation Service)."""
        self._keys[node_id] = pub

    def public_key(self, node_id: str) -> Optional[Ed25519PublicKey]:
        """Return the public key for node_id, or None if unknown."""
        return self._keys.get(node_id)

    def is_known(self, node_id: str) -> bool:
        """True iff node_id is registered."""
        return node_id in self._keys

    # OPTIONAL (workflow §3 step 4): sign the whole directory with a root key so
    # a verifier only needs to trust ONE key. Add sign_directory()/verify here.
