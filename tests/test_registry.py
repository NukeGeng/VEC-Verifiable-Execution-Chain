"""
test_registry.py — Phase 0 (Bootstrap) key registry.

Covers VEC_Workflow.md §3: the verifier only trusts keys registered here; an
unknown node_id must be treated as suspect.
"""

from __future__ import annotations

from vec import crypto
from vec.chain import Identity
from vec.registry import Registry


def test_register_and_lookup_three_nodes() -> None:
    """Registering client/middle/backend returns each node's exact public key."""
    reg = Registry()
    ids = {name: Identity.create(name) for name in ("client", "middle", "backend")}
    for identity in ids.values():
        reg.register(identity)

    for name, identity in ids.items():
        got = reg.public_key(name)
        assert got is not None
        # Compare by key fingerprint (raw bytes), not object identity.
        assert crypto.public_key_id(got) == crypto.public_key_id(identity.public_key)
        assert reg.is_known(name) is True


def test_unknown_node_is_not_known() -> None:
    """An unregistered node_id is unknown and has no key."""
    reg = Registry()
    reg.register(Identity.create("client"))

    assert reg.is_known("unknown") is False
    assert reg.public_key("unknown") is None


def test_register_public_bare_key() -> None:
    """A bare public key (Attestation Service) can be stored and retrieved."""
    reg = Registry()
    svc = Identity.create("attestation-service")

    reg.register_public("attestation-service", svc.public_key)

    got = reg.public_key("attestation-service")
    assert got is not None
    assert crypto.public_key_id(got) == crypto.public_key_id(svc.public_key)
    assert reg.is_known("attestation-service") is True
