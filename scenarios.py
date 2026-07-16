"""
scenarios.py — shared scenario engine for the VEC demo surfaces.

demo.py (CLI) and web/server.py (Flask) MUST tell the same story: same
bootstrap, same five scenarios, same verdicts (CLAUDE.md definition of done).
This module is the single implementation; the CLI renders ANSI and the web
renders JSON from the same structured ScenarioOutcome.

Environment invariants kept here so both surfaces inherit them:
  * golden measurements are REGISTERED before any attestation (no
    trust-on-first-use hole);
  * the session token is refreshed near expiry (re-attest, workflow §8.1);
  * ONE persistent ReplayGuard serves all requests in the env;
  * a signed checkpoint is published after EVERY log append, so inclusion
    proofs can always be verified against a published anchor;
  * scenario 5 demonstrates log tampering on a SCRATCH log — it never corrupts
    the shared transparency log.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

from vec import crypto
from vec.attestation import (
    AttestationClaim,
    AttestationService,
    AttestedSession,
)
from vec.chain import ChainResult, Envelope, Identity, Link, Node, build_chain
from vec.incident import AnomalyEvent, handle_failure
from vec.log_service import Checkpoint, TransparencyLog
from vec.merkle import MerkleLog
from vec.policy import VerificationPolicy
from vec.registry import Registry
from vec.storage import (
    SQLiteReplayGuard,
    SQLiteStateStore,
    SQLiteTransparencyLog,
    StorageIntegrityError,
)
from vec.verifier import (
    LOG_TAMPER,
    ReplayGuard,
    ReplayProtection,
    Verdict,
    verify_chain,
)

MEASUREMENT = "sha256:golden-runtime-v1"
PAYLOAD = {"action": "transfer", "to": "alice", "amount": 100}
NODE_NAMES = ("client", "middle", "backend")

SCENARIO_TITLES = {
    1: "Đường trung thực (honest path)",
    2: "Middle sửa payload + ký TRUNG THỰC → NODE_TAMPER",
    3: "Middle sửa payload + NÓI DỐI → TAMPER_HOP",
    4: "Link ký bằng khóa LẠ (không trong registry) → FORGED",
    5: "Kẻ vận hành sửa LOG cũ → root đổi ≠ checkpoint (LOG_TAMPER)",
}


def tamper_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """The demo attack: inflate the transfer amount."""
    return {**payload, "amount": 999_999}


# --------------------------------------------------------------------------- #
# Environment
# --------------------------------------------------------------------------- #

@dataclass
class Env:
    """Phase 0+1 state shared by every scenario run in one session."""
    ids: dict[str, Identity]
    reg: Registry
    svc: AttestationService
    attested_session: AttestedSession
    verifier_priv: Any
    verifier_pub: Any
    log: TransparencyLog
    guard: ReplayProtection
    policy: VerificationPolicy
    store: Optional[SQLiteStateStore] = None
    checkpoint: Optional[Checkpoint] = None  # latest published checkpoint

    @property
    def svc_pub(self) -> Any:
        return self.svc.public_key


def _issue_attested_session(
    svc: AttestationService,
    ids: dict[str, Identity],
) -> AttestedSession:
    challenge = crypto.new_nonce()
    bundle = svc.attest_bundle(
        tuple(
            AttestationClaim(name, MEASUREMENT, ids[name].public_key)
            for name in NODE_NAMES
        ),
        challenge=challenge,
    )
    return AttestedSession(challenge, bundle)


def _attested_session_valid(
    attested: AttestedSession,
    svc: AttestationService,
    ids: dict[str, Identity],
    *,
    now: float,
) -> bool:
    bundle = attested.bundle
    tokens = {token.node_id: token for token in bundle.tokens}
    if (
        attested.expected_challenge != bundle.challenge
        or len(tokens) != len(bundle.tokens)
        or set(tokens) != set(NODE_NAMES)
    ):
        return False
    return all(
        token.session_id == bundle.session_id
        and token.challenge == bundle.challenge
        and token.measurement == MEASUREMENT
        and token.key_fingerprint == crypto.public_key_id(ids[name].public_key)
        and AttestationService.verify_token(token, svc.public_key, now=now)
        for name, token in tokens.items()
    )


def _bootstrap(store: SQLiteStateStore | None = None) -> Env:
    """Build either an ephemeral or persistent VEC service environment."""
    reg = Registry()
    if store is None:
        ids = {name: Identity.create(name) for name in NODE_NAMES}
        svc_priv, _ = crypto.generate_keypair()
        verifier_priv, verifier_pub = crypto.generate_keypair()
        log_priv, _ = crypto.generate_keypair()
    else:
        ids = {}
        for name in NODE_NAMES:
            private_key = store.get_or_create_private_key(f"node:{name}")
            ids[name] = Identity(name, private_key, private_key.public_key())
        svc_priv = store.get_or_create_private_key("attestation-service")
        verifier_priv = store.get_or_create_private_key("verifier")
        verifier_pub = verifier_priv.public_key()
        log_priv = store.get_or_create_private_key("transparency-log")
    for identity in ids.values():
        reg.register(identity)

    svc = AttestationService(
        svc_priv,
        expected_measurements={name: MEASUREMENT for name in NODE_NAMES},
    )
    reg.register_public("attestation-service", svc.public_key)
    if store is None:
        attested_session = _issue_attested_session(svc, ids)
        log: TransparencyLog = TransparencyLog(log_priv)
        guard: ReplayProtection = ReplayGuard()
    else:
        session_record = store.load_active_session()
        if session_record is None:
            attested_session = _issue_attested_session(svc, ids)
            store.save_active_session(attested_session.to_record())
        else:
            try:
                persisted = AttestedSession.from_record(session_record)
                # Verify signed contents at issuance even when normal expiry
                # requires a fresh ceremony; corruption must not be hidden by
                # auto-refresh.
                issued_at = min(
                    (token.issued_at for token in persisted.bundle.tokens),
                    default=0.0,
                )
                persisted_valid = _attested_session_valid(
                    persisted,
                    svc,
                    ids,
                    now=issued_at,
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise StorageIntegrityError(
                    "invalid persisted attestation session fields"
                ) from exc
            if not persisted_valid:
                raise StorageIntegrityError(
                    "persisted attestation session failed verification"
                )
            if time.time() >= persisted.bundle.valid_until - 60.0:
                persisted = _issue_attested_session(svc, ids)
                store.save_active_session(persisted.to_record())
            attested_session = persisted
        log = SQLiteTransparencyLog(store, log_priv)
        guard = SQLiteReplayGuard(store)

    policy = VerificationPolicy(
        expected_nodes=NODE_NAMES,
        forwarder_ids=frozenset({"middle"}),
        transformer_ids=frozenset({"backend"}),
    )
    return Env(
        ids=ids, reg=reg, svc=svc, attested_session=attested_session,
        verifier_priv=verifier_priv, verifier_pub=verifier_pub,
        log=log, guard=guard,
        policy=policy, store=store,
        checkpoint=log.latest_checkpoint,
    )


def bootstrap() -> Env:
    """Build a fresh in-memory environment for CLI and unit tests."""
    return _bootstrap()


def bootstrap_persistent(path: str) -> Env:
    """Build a restart-safe environment backed by a local SQLite database."""
    return _bootstrap(SQLiteStateStore(path))


def fresh_attestation(
    env: Env,
    margin_seconds: float = 60.0,
) -> AttestedSession:
    """Atomically replace the all-node bundle when it nears expiry."""
    current = env.attested_session
    if time.time() < current.bundle.valid_until - margin_seconds:
        return current

    challenge = crypto.new_nonce()
    bundle = env.svc.attest_bundle(
        tuple(
            AttestationClaim(name, MEASUREMENT, env.ids[name].public_key)
            for name in NODE_NAMES
        ),
        challenge=challenge,
    )
    refreshed = AttestedSession(challenge, bundle)
    if env.store is not None:
        env.store.save_active_session(refreshed.to_record())
    env.attested_session = refreshed
    return refreshed


def make_chain(
    env: Env,
    *,
    transform: Optional[Callable[[Any], Any]] = None,
    honest_report: bool = True,
) -> ChainResult:
    """Run one request client -> middle -> backend under the current session."""
    attested = fresh_attestation(env)
    client = Node(env.ids["client"])
    middle = Node(
        env.ids["middle"], transform=transform, honest_report=honest_report,
    )
    backend = Node(env.ids["backend"])
    return build_chain(
        client,
        [middle, backend],
        PAYLOAD,
        session_id=attested.bundle.session_id,
    )


def forge_link(orig: Link, signer: Identity) -> Link:
    """Rebuild a link under a different (unregistered) identity — attack T4."""
    bad = Link(
        node_id=signer.name,
        prev_link_hash=orig.prev_link_hash,
        input_hash=orig.input_hash,
        output_hash=orig.output_hash,
        session_id=orig.session_id,
        counter=orig.counter,
        nonce=orig.nonce,
        timestamp=orig.timestamp,
    )
    bad.signature = crypto.sign(signer.private_key, crypto.canonical(bad.core()))
    return bad


def verify(env: Env, result: ChainResult) -> Verdict:
    """Audit a chain with the env's persistent replay guard."""
    attested = env.attested_session
    return verify_chain(
        result.request_id,
        result.links,
        policy=env.policy,
        registry=env.reg,
        bundle=attested.bundle,
        service_pub=env.svc_pub,
        expected_challenge=attested.expected_challenge,
        replay=env.guard,
    )


def publish_checkpoint(env: Env) -> Checkpoint:
    """Publish (and remember) a signed checkpoint over the shared log."""
    env.checkpoint = env.log.checkpoint()
    return env.checkpoint


def log_envelope(env: Env, result: ChainResult) -> int:
    """Append a completed request envelope, then publish a checkpoint."""
    record = Envelope(
        result.request_id, result.session_id, result.delivered_payload,
        result.links,
    ).to_record()
    index, _ = env.log.append_record(record)
    publish_checkpoint(env)
    return index


def record_incident(
    env: Env, verdict: Verdict, alert: Optional[Callable[[str], None]] = None
) -> AnomalyEvent:
    """Signed AnomalyEvent into the shared log + fresh checkpoint over it."""
    event = handle_failure(verdict, env.verifier_priv, env.log, alert=alert)
    publish_checkpoint(env)
    return event


# --------------------------------------------------------------------------- #
# Scenario outcomes
# --------------------------------------------------------------------------- #

@dataclass
class ScenarioOutcome:
    scenario: int
    title: str
    payload: Any
    delivered: Any
    links: list[Link]
    verdict: Verdict
    anomaly: Optional[AnomalyEvent] = None
    # scenario 5 only: the scratch-log tampering demonstration
    log_demo: Optional[dict[str, Any]] = None


def _run_verified(
    env: Env, n: int, alert: Optional[Callable[[str], None]],
    *,
    transform: Optional[Callable[[Any], Any]] = None,
    honest_report: bool = True,
    forge_at: Optional[int] = None,
) -> ScenarioOutcome:
    """Common body for scenarios 1-4: build, (maybe) attack, verify, record."""
    result = make_chain(env, transform=transform, honest_report=honest_report)
    if forge_at is not None:
        result.links[forge_at] = forge_link(
            result.links[forge_at], Identity.create("evil")
        )
    verdict = verify(env, result)

    anomaly: Optional[AnomalyEvent] = None
    if verdict.ok:
        log_envelope(env, result)
    else:
        anomaly = record_incident(env, verdict, alert)

    return ScenarioOutcome(
        scenario=n, title=SCENARIO_TITLES[n],
        payload=PAYLOAD, delivered=result.delivered_payload,
        links=result.links, verdict=verdict, anomaly=anomaly,
    )


def _run_log_tamper(
    env: Env, alert: Optional[Callable[[str], None]]
) -> ScenarioOutcome:
    """
    Scenario 5 — a malicious log operator rewrites a stored leaf. Runs on a
    SCRATCH log so the shared transparency log stays intact; the detection
    (signed AnomalyEvent) still lands in the shared log.
    """
    result = make_chain(env)
    record = Envelope(
        result.request_id, result.session_id, result.delivered_payload,
        result.links,
    ).to_record()

    scratch_priv, _ = crypto.generate_keypair()
    scratch = TransparencyLog(scratch_priv)
    index, _ = scratch.append_record(record)
    second_record = {"request_id": "r2", "note": "another request"}
    scratch.append_record(second_record)

    cp = scratch.checkpoint()  # published, signed root over the full tree
    proof = scratch.inclusion_proof(index, cp.tree_size)
    proof_valid_before = MerkleLog.verify_inclusion(record, proof, cp.root)

    # Rebuild a malicious view instead of exposing a production mutation API.
    rewritten = TransparencyLog(scratch_priv, log_id=scratch.log_id)
    rewritten.append_record({**record, "chain": ["TAMPERED"]})
    rewritten.append_record(second_record)
    new_root = rewritten.current_root()

    verdict = Verdict(
        request_id=result.request_id, ok=False, reason=LOG_TAMPER,
        culprit="log-operator",
        evidence=[{"published_root": cp.root, "recomputed_root": new_root}],
    )
    anomaly = record_incident(env, verdict, alert)

    return ScenarioOutcome(
        scenario=5, title=SCENARIO_TITLES[5],
        payload=PAYLOAD, delivered=result.delivered_payload,
        links=result.links, verdict=verdict, anomaly=anomaly,
        log_demo={
            "index": index,
            "published_root": cp.root,
            "recomputed_root": new_root,
            "proof_valid_before": proof_valid_before,
            "tampered": new_root != cp.root,
        },
    )


def run_scenario(
    env: Env, n: int, alert: Optional[Callable[[str], None]] = None
) -> ScenarioOutcome:
    """Run scenario 1..5 against the env; raises KeyError for unknown n."""
    if n == 1:
        return _run_verified(env, 1, alert)
    if n == 2:
        return _run_verified(env, 2, alert, transform=tamper_payload)
    if n == 3:
        return _run_verified(
            env, 3, alert, transform=tamper_payload, honest_report=False
        )
    if n == 4:
        return _run_verified(env, 4, alert, forge_at=1)
    if n == 5:
        return _run_log_tamper(env, alert)
    raise KeyError(f"unknown scenario {n}")
