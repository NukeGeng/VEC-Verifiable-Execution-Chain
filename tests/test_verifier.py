"""
test_verifier.py — Phase 4: the 6-step audit (the heart of VEC).

Covers the full threat table (Design Doc §4.4 / Workflow §8.1). Each row asserts
BOTH the failure reason AND the localized culprit — detecting tampering without
naming the culprit is the dangerous failure mode we must avoid.
"""

from __future__ import annotations

import time

from vec import crypto
from vec.attestation import AttestationService
from vec.chain import Identity, Link, Node, build_chain
from vec.policy import VerificationPolicy
from vec.registry import Registry
from vec.verifier import (
    BAD_SESSION,
    CHAIN_BROKEN,
    FORGED,
    NODE_TAMPER,
    REPLAY,
    TAMPER_HOP,
    ReplayGuard,
    verify_chain,
)

PAYLOAD = {"action": "transfer", "to": "alice", "amount": 100}
TAMPER = lambda p: {**p, "amount": 999_999}  # noqa: E731
POLICY = VerificationPolicy(
    expected_nodes=("client", "middle", "backend"),
    forwarder_ids=frozenset({"middle"}),
)


def _bootstrap():
    """Registry with client/middle/backend + an attestation token for the session."""
    reg = Registry()
    ids = {name: Identity.create(name) for name in ("client", "middle", "backend")}
    for identity in ids.values():
        reg.register(identity)

    svc_priv, svc_pub = crypto.generate_keypair()
    svc = AttestationService(svc_priv)
    reg.register_public("attestation-service", svc_pub)
    token = svc.attest("client", measurement="m")
    return ids, reg, svc_pub, token


def _build(ids, token, *, transform=None, honest_report=True, session_id=None):
    """Run a request client -> middle -> backend with the given middle behaviour."""
    session_id = session_id or token.session_id
    client = Node(ids["client"], is_forwarder=False)
    middle = Node(
        ids["middle"], transform=transform, honest_report=honest_report,
        is_forwarder=True,
    )
    backend = Node(ids["backend"], is_forwarder=False)
    return build_chain(client, [middle, backend], PAYLOAD, session_id=session_id)


def _verify(result, reg, svc_pub, token, guard=None):
    return verify_chain(
        result.request_id, result.links, POLICY, result.forwarder_ids,
        reg, token, svc_pub, guard or ReplayGuard(),
    )


# --------------------------------------------------------------------------- #
# Threat table
# --------------------------------------------------------------------------- #

def test_honest_path_passes():
    """Honest path -> ok=True, no reason."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)

    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is True
    assert verdict.reason is None


def test_node_tamper_honest_report():
    """T1: middle modifies payload but signs honestly -> NODE_TAMPER @middle."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token, transform=TAMPER, honest_report=True)

    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is False
    assert verdict.reason == NODE_TAMPER
    assert verdict.culprit == "middle"


def test_tamper_hop_lying_report():
    """T2: middle modifies payload and lies -> TAMPER_HOP @middle->backend."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token, transform=TAMPER, honest_report=False)

    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is False
    assert verdict.reason == TAMPER_HOP
    assert verdict.culprit == "middle->backend"


def test_chain_broken_dropped_link():
    """T3: removing a link breaks the hash pointer -> CHAIN_BROKEN."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)
    result.links = [result.links[0], result.links[2]]  # drop the middle link

    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "client->backend"


def test_forged_unknown_signer():
    """T4: a link signed by an identity not in the registry -> FORGED."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)

    evil = Identity.create("evil")  # never registered
    orig = result.links[1]
    bad = Link(
        node_id="evil",
        prev_link_hash=orig.prev_link_hash,
        input_hash=orig.input_hash,
        output_hash=orig.output_hash,
        session_id=orig.session_id,
        counter=orig.counter,
        nonce=orig.nonce,
        timestamp=orig.timestamp,
    )
    bad.signature = crypto.sign(evil.private_key, crypto.canonical(bad.core()))
    result.links[1] = bad

    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is False
    assert verdict.reason == FORGED
    assert verdict.culprit == "evil"


def test_replay_same_chain_twice():
    """T5: replaying the same chain under a shared guard -> REPLAY."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)
    guard = ReplayGuard()

    first = _verify(result, reg, svc_pub, token, guard)
    assert first.ok is True

    second = _verify(result, reg, svc_pub, token, guard)
    assert second.ok is False
    assert second.reason == REPLAY
    assert second.culprit == "client"  # first link replayed


def test_bad_session_expired_token():
    """Attestation expired -> BAD_SESSION @session."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)

    token.valid_until = time.time() - 1  # expire it
    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is False
    assert verdict.reason == BAD_SESSION
    assert verdict.culprit == "session"


def test_empty_chain_is_rejected():
    """A stripped-out chain proves nothing and must not PASS."""
    ids, reg, svc_pub, token = _bootstrap()

    verdict = verify_chain(
        "req-empty", [], POLICY, set(), reg, token, svc_pub, ReplayGuard()
    )
    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN


def test_dropped_genesis_is_rejected():
    """Removing the genesis link (the client's commitment) must not PASS."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)
    result.links = result.links[1:]  # strip genesis: [middle, backend]

    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "middle"  # the non-genesis head


def test_truncated_backend_is_rejected():
    """A valid prefix is not a complete trusted route."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)
    result.links = result.links[:-1]

    verdict = _verify(result, reg, svc_pub, token)

    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "route"
    assert verdict.evidence[0]["actual_nodes"] == ["client", "middle"]


def test_genesis_only_is_rejected():
    """A signed client commitment alone is not end-to-end execution proof."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token)
    result.links = result.links[:1]

    verdict = _verify(result, reg, svc_pub, token)

    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "route"


def test_reordered_registered_nodes_are_rejected():
    """Known signatures do not authorize a route different from policy."""
    ids, reg, svc_pub, token = _bootstrap()
    result = build_chain(
        Node(ids["client"], is_forwarder=False),
        [Node(ids["backend"], is_forwarder=False),
         Node(ids["middle"], is_forwarder=True)],
        PAYLOAD,
        session_id=token.session_id,
    )

    verdict = _verify(result, reg, svc_pub, token)

    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "route"


def test_culprit_nodes_localize_exactly():
    """culprit_nodes carries exact node ids (no substring parsing needed)."""
    ids, reg, svc_pub, token = _bootstrap()

    tampered = _build(ids, token, transform=TAMPER, honest_report=True)
    v1 = _verify(tampered, reg, svc_pub, token)
    assert v1.culprit_nodes == ["middle"]

    lying = _build(ids, token, transform=TAMPER, honest_report=False)
    v2 = _verify(lying, reg, svc_pub, token)
    assert v2.culprit_nodes == ["middle", "backend"]  # both hop ends


def test_shared_guard_accepts_distinct_requests():
    """One long-lived ReplayGuard must not flag two DIFFERENT honest requests."""
    ids, reg, svc_pub, token = _bootstrap()
    guard = ReplayGuard()

    first = _verify(_build(ids, token), reg, svc_pub, token, guard)
    second = _verify(_build(ids, token), reg, svc_pub, token, guard)

    assert first.ok is True
    assert second.ok is True  # fresh request_id + nonces => not a replay


def test_bad_session_wrong_binding():
    """Links referencing a different session than the token -> BAD_SESSION."""
    ids, reg, svc_pub, token = _bootstrap()
    result = _build(ids, token, session_id="some-other-session")

    verdict = _verify(result, reg, svc_pub, token)
    assert verdict.ok is False
    assert verdict.reason == BAD_SESSION
    assert verdict.culprit == "session"
