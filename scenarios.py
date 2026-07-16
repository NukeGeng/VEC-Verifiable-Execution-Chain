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

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from vec import crypto
from vec.attestation import (
    AttestationClaim,
    AttestationService,
    AttestedSession,
)
from vec.chain import ChainResult, Envelope, Identity, Link, Node, build_chain
from vec.incident import (
    AnomalyEvent,
    build_anomaly_event,
    emit_alert,
    handle_failure,
)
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
    BAD_SESSION,
    LOG_TAMPER,
    ReplayGuard,
    ReplayProtection,
    Verdict,
    verify_chain,
)

MEASUREMENT = "sha256:golden-runtime-v1"
PAYLOAD = {"action": "transfer", "to": "alice", "amount": 100}
NODE_NAMES = ("client", "middle", "backend")
_SESSION_CHALLENGE_PREFIX = "vec-session-v1"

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
    _attestation_lock: threading.RLock = field(
        default_factory=threading.RLock,
        init=False,
        repr=False,
    )
    _attested_sessions: dict[str, AttestedSession] = field(
        default_factory=dict,
        init=False,
        repr=False,
    )

    def __post_init__(self) -> None:
        session_id = self.attested_session.bundle.session_id
        self._attested_sessions[session_id] = self.attested_session

    @property
    def svc_pub(self) -> Any:
        return self.svc.public_key


def _issue_attested_session(
    svc: AttestationService,
    ids: dict[str, Identity],
    current: AttestedSession | None = None,
) -> AttestedSession:
    if current is None:
        sequence = 1
        previous_session_id = None
    else:
        current_sequence, _ = _session_lineage(current)
        sequence = current_sequence + 1 if current_sequence else 1
        previous_session_id = current.bundle.session_id
    challenge = ":".join((
        _SESSION_CHALLENGE_PREFIX,
        str(sequence),
        previous_session_id or "-",
        crypto.new_nonce(),
    ))
    bundle = svc.attest_bundle(
        tuple(
            AttestationClaim(name, MEASUREMENT, ids[name].public_key)
            for name in NODE_NAMES
        ),
        challenge=challenge,
    )
    return AttestedSession(challenge, bundle)


def _session_lineage(
    attested: AttestedSession,
) -> tuple[int, str | None]:
    """Read signed sequence/previous-session data encoded in the challenge."""
    challenge = attested.expected_challenge
    if not challenge.startswith(f"{_SESSION_CHALLENGE_PREFIX}:"):
        # Compatibility root for a database created before signed lineage.
        return 0, None
    parts = challenge.split(":")
    if len(parts) != 4:
        raise StorageIntegrityError("invalid signed session lineage challenge")
    _, raw_sequence, raw_previous, nonce = parts
    try:
        sequence = int(raw_sequence)
        bytes.fromhex(nonce)
        if raw_previous != "-":
            bytes.fromhex(raw_previous)
    except ValueError as exc:
        raise StorageIntegrityError("invalid signed session lineage fields") from exc
    if (
        sequence < 1
        or len(nonce) != 32
        or (raw_previous != "-" and len(raw_previous) != 32)
    ):
        raise StorageIntegrityError("invalid signed session lineage fields")
    return sequence, None if raw_previous == "-" else raw_previous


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
        or any(
            token.issued_at != bundle.tokens[0].issued_at
            or token.valid_until != bundle.tokens[0].valid_until
            for token in bundle.tokens
        )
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


def _parse_persisted_session(
    record: dict[str, Any],
    svc: AttestationService,
    ids: dict[str, Identity],
) -> AttestedSession:
    """Parse and authenticate persisted contents at their signed issue time."""
    try:
        persisted = AttestedSession.from_record(record)
        issued_at = min(
            (token.issued_at for token in persisted.bundle.tokens),
            default=0.0,
        )
        valid = _attested_session_valid(
            persisted,
            svc,
            ids,
            now=issued_at,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise StorageIntegrityError(
            "invalid persisted attestation session fields"
        ) from exc
    if not valid:
        raise StorageIntegrityError(
            "persisted attestation session failed verification"
        )
    return persisted


def _load_verified_active_session(
    store: SQLiteStateStore,
    svc: AttestationService,
    ids: dict[str, Identity],
) -> AttestedSession:
    """Authenticate the active pointer and reject selective history rollback."""
    active_record, history_records = store.load_attestation_state()
    if active_record is None:
        raise StorageIntegrityError("active attestation session is missing")
    active = _parse_persisted_session(active_record, svc, ids)
    history = [
        _parse_persisted_session(record, svc, ids)
        for record in history_records
    ]
    matching = [
        session
        for session in history
        if session.bundle.session_id == active.bundle.session_id
    ]
    if matching != [active]:
        raise StorageIntegrityError(
            "active attestation session does not match immutable history"
        )

    legacy: list[AttestedSession] = []
    by_sequence: dict[int, AttestedSession] = {}
    for session in history:
        sequence, _ = _session_lineage(session)
        if sequence == 0:
            legacy.append(session)
        elif sequence in by_sequence:
            raise StorageIntegrityError("duplicate signed session sequence")
        else:
            by_sequence[sequence] = session
    if len(legacy) > 1:
        raise StorageIntegrityError(
            "multiple legacy sessions have no signed ordering"
        )
    if by_sequence:
        maximum = max(by_sequence)
        if set(by_sequence) != set(range(1, maximum + 1)):
            raise StorageIntegrityError("signed session sequence has a gap")
        for sequence in range(1, maximum + 1):
            _, previous_id = _session_lineage(by_sequence[sequence])
            if sequence == 1:
                expected_previous = (
                    legacy[0].bundle.session_id if legacy else None
                )
            else:
                expected_previous = by_sequence[sequence - 1].bundle.session_id
            if previous_id != expected_previous:
                raise StorageIntegrityError("signed session lineage is broken")
        newest = by_sequence[maximum]
    elif legacy:
        newest = legacy[0]
    else:
        raise StorageIntegrityError("attestation session history is empty")
    if active.bundle.session_id != newest.bundle.session_id:
        raise StorageIntegrityError(
            "active attestation session pointer was rolled back"
        )
    return active


def _rotate_persistent_session(
    store: SQLiteStateStore,
    svc: AttestationService,
    ids: dict[str, Identity],
    current: AttestedSession,
) -> AttestedSession:
    """Rotate with CAS, retrying if the winning session is already unusable."""
    candidate = _issue_attested_session(svc, ids, current)
    expected_id = current.bundle.session_id
    for _ in range(4):
        store.compare_and_swap_active_session(
            expected_id,
            candidate.to_record(),
        )
        active = _load_verified_active_session(store, svc, ids)
        active_valid = _attested_session_valid(
            active,
            svc,
            ids,
            now=time.time(),
        )
        if active_valid:
            return active
        expected_id = active.bundle.session_id
        candidate = _issue_attested_session(svc, ids, active)
    raise RuntimeError("attestation rotation did not converge")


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
            candidate = _issue_attested_session(svc, ids)
            store.compare_and_swap_active_session(
                None,
                candidate.to_record(),
            )
            attested_session = _load_verified_active_session(store, svc, ids)
        else:
            persisted = _parse_persisted_session(session_record, svc, ids)
            store.save_attested_session(persisted.to_record())
            persisted = _load_verified_active_session(store, svc, ids)
            if time.time() >= persisted.bundle.valid_until - 60.0:
                persisted = _rotate_persistent_session(
                    store,
                    svc,
                    ids,
                    persisted,
                )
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
    with env._attestation_lock:
        current = env.attested_session
        if time.time() < current.bundle.valid_until - margin_seconds:
            return current

        if env.store is None:
            refreshed = _issue_attested_session(env.svc, env.ids, current)
        else:
            refreshed = _rotate_persistent_session(
                env.store,
                env.svc,
                env.ids,
                current,
            )
        env.attested_session = refreshed
        env._attested_sessions[refreshed.bundle.session_id] = refreshed
        return refreshed


def _resolve_attested_session(
    env: Env,
    session_id: str,
) -> AttestedSession | None:
    """Resolve only verifier-owned session state matching this request."""
    if not session_id:
        return None
    with env._attestation_lock:
        cached = env._attested_sessions.get(session_id)
        if cached is not None:
            return cached
    if env.store is None:
        return None

    record = env.store.load_attested_session(session_id)
    if record is None:
        return None
    loaded = _parse_persisted_session(record, env.svc, env.ids)
    if loaded.bundle.session_id != session_id:
        raise StorageIntegrityError(
            "persisted session history is indexed under the wrong id"
        )
    with env._attestation_lock:
        return env._attested_sessions.setdefault(session_id, loaded)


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


def verify(
    env: Env,
    result: ChainResult,
    *,
    replay: ReplayProtection | None = None,
) -> Verdict:
    """Audit a chain with the env's persistent replay guard."""
    attested = _resolve_attested_session(env, result.session_id)
    if attested is None:
        return Verdict(
            result.request_id,
            ok=False,
            reason=BAD_SESSION,
            culprit="session",
            evidence=[{
                "attestation_error": "unknown request session",
                "session_id": result.session_id,
            }],
        )
    return verify_chain(
        result.request_id,
        result.links,
        policy=env.policy,
        registry=env.reg,
        bundle=attested.bundle,
        service_pub=env.svc_pub,
        expected_challenge=attested.expected_challenge,
        replay=env.guard if replay is None else replay,
    )


def publish_checkpoint(env: Env) -> Checkpoint:
    """Publish (and remember) a signed checkpoint over the shared log."""
    env.checkpoint = env.log.checkpoint()
    return env.checkpoint


def log_envelope(env: Env, result: ChainResult) -> int:
    """Append a completed request envelope and its checkpoint atomically."""
    record = Envelope(
        result.request_id, result.session_id, result.delivered_payload,
        result.links,
    ).to_record()
    receipt = env.log.append_and_checkpoint(record)
    env.checkpoint = receipt.checkpoint
    return receipt.index


def record_incident(
    env: Env, verdict: Verdict, alert: Optional[Callable[[str], None]] = None
) -> AnomalyEvent:
    """Signed AnomalyEvent into the shared log + fresh checkpoint over it."""
    event = handle_failure(verdict, env.verifier_priv, env.log, alert=alert)
    env.checkpoint = env.log.latest_checkpoint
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

    anomaly: Optional[AnomalyEvent]
    if env.store is not None:
        if not isinstance(env.guard, SQLiteReplayGuard) or not isinstance(
            env.log,
            SQLiteTransparencyLog,
        ):
            raise TypeError("persistent env requires SQLite guard and log")
        with env.store.transaction(write=True) as connection:
            verdict = verify(
                env,
                result,
                replay=env.guard.bind(connection),
            )
            if verdict.ok:
                anomaly = None
                record = Envelope(
                    result.request_id,
                    result.session_id,
                    result.delivered_payload,
                    result.links,
                ).to_record()
            else:
                anomaly = build_anomaly_event(verdict, env.verifier_priv)
                record = anomaly.to_record()
            receipt = env.log.append_and_checkpoint(
                record,
                connection=connection,
            )
        env.checkpoint = receipt.checkpoint
        if anomaly is not None and alert is not None:
            emit_alert(anomaly, alert)
    else:
        verdict = verify(env, result)
        if verdict.ok:
            anomaly = None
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
