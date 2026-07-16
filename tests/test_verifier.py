"""The six-step verifier, including trusted policy and per-node attestation."""

from __future__ import annotations

from dataclasses import replace

import pytest

from vec import crypto
from vec.attestation import (
    AttestationBundle,
    AttestationClaim,
    AttestationService,
    AttestedSession,
)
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
    Verdict,
    verify_chain,
)

NODES = ("client", "middle", "backend")
PAYLOAD = {"action": "transfer", "to": "alice", "amount": 100}
TAMPER = lambda p: {**p, "amount": 999_999}  # noqa: E731
POLICY = VerificationPolicy(
    expected_nodes=NODES,
    forwarder_ids=frozenset({"middle"}),
    transformer_ids=frozenset({"backend"}),
)


def _bootstrap() -> tuple[
    dict[str, Identity],
    Registry,
    AttestationService,
    AttestedSession,
]:
    reg = Registry()
    ids = {name: Identity.create(name) for name in NODES}
    for identity in ids.values():
        reg.register(identity)

    svc_priv, _ = crypto.generate_keypair()
    svc = AttestationService(
        svc_priv,
        expected_measurements={name: "m" for name in NODES},
    )
    reg.register_public("attestation-service", svc.public_key)
    challenge = "verifier-owned-challenge"
    bundle = svc.attest_bundle(
        tuple(
            AttestationClaim(name, "m", ids[name].public_key)
            for name in NODES
        ),
        challenge=challenge,
    )
    return ids, reg, svc, AttestedSession(challenge, bundle)


def _build(
    ids: dict[str, Identity],
    attested: AttestedSession,
    *,
    transform=None,
    honest_report: bool = True,
    session_id: str | None = None,
):
    session_id = session_id or attested.bundle.session_id
    client = Node(ids["client"])
    middle = Node(
        ids["middle"],
        transform=transform,
        honest_report=honest_report,
    )
    backend = Node(ids["backend"])
    return build_chain(client, [middle, backend], PAYLOAD, session_id=session_id)


def _verify(
    result,
    reg: Registry,
    svc: AttestationService,
    attested: AttestedSession,
    guard: ReplayGuard | None = None,
    *,
    bundle: AttestationBundle | None = None,
    expected_challenge: str | None = None,
) -> Verdict:
    return verify_chain(
        result.request_id,
        result.links,
        policy=POLICY,
        registry=reg,
        bundle=bundle or attested.bundle,
        service_pub=svc.public_key,
        expected_challenge=(
            attested.expected_challenge
            if expected_challenge is None
            else expected_challenge
        ),
        replay=guard or ReplayGuard(),
    )


def _assert_bad_session(verdict: Verdict) -> None:
    assert verdict.ok is False
    assert verdict.reason == BAD_SESSION
    assert verdict.culprit == "session"
    assert verdict.culprit_nodes == []


def test_honest_path_passes() -> None:
    ids, reg, svc, attested = _bootstrap()
    verdict = _verify(_build(ids, attested), reg, svc, attested)

    assert verdict.ok is True
    assert verdict.reason is None


def test_node_tamper_honest_report() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested, transform=TAMPER, honest_report=True)

    verdict = _verify(result, reg, svc, attested)

    assert verdict.ok is False
    assert verdict.reason == NODE_TAMPER
    assert verdict.culprit == "middle"


def test_tamper_hop_lying_report() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested, transform=TAMPER, honest_report=False)

    verdict = _verify(result, reg, svc, attested)

    assert verdict.ok is False
    assert verdict.reason == TAMPER_HOP
    assert verdict.culprit == "middle->backend"


def test_chain_broken_dropped_link() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    result.links = [result.links[0], result.links[2]]

    verdict = _verify(result, reg, svc, attested)

    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "client->backend"


def test_forged_unknown_signer() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    evil = Identity.create("evil")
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

    verdict = _verify(result, reg, svc, attested)

    assert verdict.ok is False
    assert verdict.reason == FORGED
    assert verdict.culprit == "evil"


def test_replay_same_chain_twice() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    guard = ReplayGuard()

    assert _verify(result, reg, svc, attested, guard).ok is True
    replayed = _verify(result, reg, svc, attested, guard)

    assert replayed.ok is False
    assert replayed.reason == REPLAY
    assert replayed.culprit == "client"


def test_bad_session_expired_token(monkeypatch: pytest.MonkeyPatch) -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    monkeypatch.setattr(
        "vec.attestation.time.time",
        lambda: attested.bundle.valid_until,
    )

    _assert_bad_session(_verify(result, reg, svc, attested))


def test_empty_chain_is_rejected() -> None:
    _, reg, svc, attested = _bootstrap()
    verdict = verify_chain(
        "req-empty",
        [],
        policy=POLICY,
        registry=reg,
        bundle=attested.bundle,
        service_pub=svc.public_key,
        expected_challenge=attested.expected_challenge,
        replay=ReplayGuard(),
    )

    assert verdict.ok is False
    assert verdict.reason == CHAIN_BROKEN


def test_dropped_genesis_is_rejected() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    result.links = result.links[1:]

    verdict = _verify(result, reg, svc, attested)

    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "middle"


def test_truncated_backend_is_rejected() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    result.links = result.links[:-1]

    verdict = _verify(result, reg, svc, attested)

    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "route"
    assert verdict.evidence[0]["actual_nodes"] == ["client", "middle"]


def test_genesis_only_is_rejected() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    result.links = result.links[:1]

    verdict = _verify(result, reg, svc, attested)

    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "route"


def test_reordered_registered_nodes_are_rejected() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = build_chain(
        Node(ids["client"]),
        [Node(ids["backend"]), Node(ids["middle"])],
        PAYLOAD,
        session_id=attested.bundle.session_id,
    )

    verdict = _verify(result, reg, svc, attested)

    assert verdict.reason == CHAIN_BROKEN
    assert verdict.culprit == "route"


def test_culprit_nodes_localize_exactly() -> None:
    ids, reg, svc, attested = _bootstrap()
    tampered = _build(ids, attested, transform=TAMPER, honest_report=True)
    lying = _build(ids, attested, transform=TAMPER, honest_report=False)

    assert _verify(tampered, reg, svc, attested).culprit_nodes == ["middle"]
    assert _verify(lying, reg, svc, attested).culprit_nodes == [
        "middle",
        "backend",
    ]


def test_shared_guard_accepts_distinct_requests() -> None:
    ids, reg, svc, attested = _bootstrap()
    guard = ReplayGuard()

    first = _verify(_build(ids, attested), reg, svc, attested, guard)
    second = _verify(_build(ids, attested), reg, svc, attested, guard)

    assert first.ok is True
    assert second.ok is True


def test_in_memory_guard_does_not_claim_prefix_before_late_conflict() -> None:
    ids, _, _, attested = _bootstrap()
    result = _build(ids, attested)
    guard = ReplayGuard()
    assert guard.check_and_record_chain(
        result.request_id,
        [result.links[1]],
    ) is None

    assert guard.check_and_record_chain(
        result.request_id,
        result.links,
    ) is result.links[1]
    assert guard.check_and_record_chain(
        result.request_id,
        [result.links[0]],
    ) is None


def test_bad_session_wrong_link_binding() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested, session_id="some-other-session")

    _assert_bad_session(_verify(result, reg, svc, attested))


def test_missing_node_token_is_bad_session() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    incomplete = replace(
        attested.bundle,
        tokens=attested.bundle.tokens[:-1],
    )

    _assert_bad_session(
        _verify(result, reg, svc, attested, bundle=incomplete)
    )


def test_duplicate_node_token_is_bad_session() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    duplicated = replace(
        attested.bundle,
        tokens=(attested.bundle.tokens[0],) + attested.bundle.tokens,
    )

    _assert_bad_session(
        _verify(result, reg, svc, attested, bundle=duplicated)
    )


def test_old_bundle_under_new_expected_challenge_is_bad_session() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)

    _assert_bad_session(
        _verify(
            result,
            reg,
            svc,
            attested,
            expected_challenge="new-verifier-challenge",
        )
    )


def test_mixed_session_tokens_are_bad_session() -> None:
    ids, reg, svc, attested = _bootstrap()
    second = svc.attest_bundle(
        tuple(
            AttestationClaim(name, "m", ids[name].public_key)
            for name in NODES
        ),
        challenge=attested.expected_challenge,
    )
    mixed = replace(
        attested.bundle,
        tokens=(
            attested.bundle.tokens[0],
            second.tokens[1],
            attested.bundle.tokens[2],
        ),
    )

    _assert_bad_session(
        _verify(
            _build(ids, attested),
            reg,
            svc,
            attested,
            bundle=mixed,
        )
    )


def test_registry_key_rotation_requires_reattestation() -> None:
    ids, reg, svc, attested = _bootstrap()
    result = _build(ids, attested)
    replacement = Identity.create("middle")
    reg.register_public("middle", replacement.public_key)

    _assert_bad_session(_verify(result, reg, svc, attested))


def test_token_order_does_not_change_bundle_semantics() -> None:
    ids, reg, svc, attested = _bootstrap()
    reordered = replace(
        attested.bundle,
        tokens=tuple(reversed(attested.bundle.tokens)),
    )

    verdict = _verify(
        _build(ids, attested),
        reg,
        svc,
        attested,
        bundle=reordered,
    )

    assert verdict.ok is True
