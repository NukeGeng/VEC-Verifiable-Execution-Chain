"""
test_pipeline.py — end-to-end provable -> AI wiring (Day 11). No mocks.

Drives the REAL core (build_chain -> verify_chain -> handle_failure -> log), then
reads those proven AnomalyEvents back through the AI pipeline. This proves the
one-way boundary: AI consumes what the verifier cryptographically established.
"""

from __future__ import annotations

from vec import crypto
from vec.attestation import AttestationService
from vec.chain import Identity, Link, Node, build_chain
from vec.incident import handle_failure
from vec.log_service import TransparencyLog
from vec.policy import VerificationPolicy
from vec.registry import Registry
from vec.verifier import FORGED, NODE_TAMPER, ReplayGuard, verify_chain

from vec_ai.pipeline import analyze, load_anomaly_events

PAYLOAD = {"action": "transfer", "amount": 100}
N_TAMPER = 20
BACKGROUND_NODES = [f"proxy-{i}" for i in range(10)]
POLICY = VerificationPolicy(
    expected_nodes=("client", "middle", "backend"),
    forwarder_ids=frozenset({"middle"}),
)


def _bootstrap():
    reg = Registry()
    ids = {name: Identity.create(name) for name in ("client", "middle", "backend")}
    for identity in ids.values():
        reg.register(identity)
    svc_priv, _ = crypto.generate_keypair()
    svc = AttestationService(svc_priv)
    reg.register_public("attestation-service", svc.public_key)
    token = svc.attest("client", measurement="m")
    verifier_priv, _ = crypto.generate_keypair()
    log_priv, _ = crypto.generate_keypair()
    return ids, reg, svc.public_key, token, verifier_priv, TransparencyLog(log_priv)


def _verify(ids, reg, svc_pub, token, result):
    return verify_chain(
        result.request_id, result.links, POLICY, result.forwarder_ids,
        reg, token, svc_pub, ReplayGuard(),
    )


def _tamper_once(ids, reg, svc_pub, token, verifier_priv, log):
    """A real request where middle modifies payload -> NODE_TAMPER @middle."""
    client = Node(ids["client"], is_forwarder=False)
    middle = Node(
        ids["middle"], transform=lambda p: {**p, "amount": 999_999},
        honest_report=True, is_forwarder=True,
    )
    backend = Node(ids["backend"], is_forwarder=False)
    result = build_chain(client, [middle, backend], PAYLOAD,
                         session_id=token.session_id)
    verdict = _verify(ids, reg, svc_pub, token, result)
    assert verdict.reason == NODE_TAMPER
    handle_failure(verdict, verifier_priv, log)


def _forge_once(ids, reg, svc_pub, token, verifier_priv, log, node_id):
    """A real request with a link signed by an unknown node -> FORGED @node_id."""
    client = Node(ids["client"], is_forwarder=False)
    middle = Node(ids["middle"], is_forwarder=True)
    backend = Node(ids["backend"], is_forwarder=False)
    result = build_chain(client, [middle, backend], PAYLOAD,
                         session_id=token.session_id)
    evil = Identity.create(node_id)
    orig = result.links[1]
    bad = Link(
        node_id=node_id, prev_link_hash=orig.prev_link_hash,
        input_hash=orig.input_hash, output_hash=orig.output_hash,
        session_id=orig.session_id, counter=orig.counter, nonce=orig.nonce,
        timestamp=orig.timestamp,
    )
    bad.signature = crypto.sign(evil.private_key, crypto.canonical(bad.core()))
    result.links[1] = bad
    verdict = _verify(ids, reg, svc_pub, token, result)
    assert verdict.reason == FORGED
    handle_failure(verdict, verifier_priv, log)


def _run_core() -> TransparencyLog:
    ids, reg, svc_pub, token, verifier_priv, log = _bootstrap()
    for _ in range(N_TAMPER):
        _tamper_once(ids, reg, svc_pub, token, verifier_priv, log)
    for node in BACKGROUND_NODES:
        _forge_once(ids, reg, svc_pub, token, verifier_priv, log, node)
    return log


def test_load_reads_all_proven_incidents() -> None:
    log = _run_core()
    events = load_anomaly_events(log)
    assert len(events) == N_TAMPER + len(BACKGROUND_NODES)
    assert sum(1 for e in events if e["culprit"] == "middle") == N_TAMPER


def test_analyze_flags_middle_and_reports_it() -> None:
    log = _run_core()
    events = load_anomaly_events(log)
    result = analyze(events)

    flagged = {f.node for f in result.findings if f.flagged}
    assert "middle" in flagged
    assert flagged == {"middle"}  # no false positives from background noise
    assert "middle" in result.report
