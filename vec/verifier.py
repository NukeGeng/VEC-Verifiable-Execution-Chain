"""
verifier.py — Phase 4: the audit / verification engine.

WORKFLOW: VEC_Workflow.md §7  (this is the heart of "which node modified it").

The verifier runs SIX checks in order and STOPS at the first failure, returning
a Verdict that localizes the culprit. Reuse the logic proven in the smoke test.

>>> IMPLEMENT verify_chain(). The contract below is fixed. <<<
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol

from . import crypto
from .attestation import AttestationBundle, AttestationService, session_binding_ok
from .chain import Link
from .policy import VerificationPolicy
from .registry import Registry

# Failure codes (workflow §7.2 / §8.1)
BAD_SESSION = "BAD_SESSION"
FORGED = "FORGED"
CHAIN_BROKEN = "CHAIN_BROKEN"
TAMPER_HOP = "TAMPER_HOP"
NODE_TAMPER = "NODE_TAMPER"
REPLAY = "REPLAY"
# Raised by log auditing (workflow §8.1), not by the 6 chain checks below.
LOG_TAMPER = "LOG_TAMPER"


@dataclass
class Verdict:
    request_id: str
    ok: bool
    reason: Optional[str] = None         # one of the codes above, or None
    culprit: Optional[str] = None        # node_id or "nodeA->nodeB" hop
    evidence: list[dict[str, Any]] = field(default_factory=list)  # offending link core(s)
    # Exact node_ids implicated — lets a UI highlight nodes without parsing the
    # culprit label (hop culprits implicate both end nodes, workflow §8.1).
    culprit_nodes: list[str] = field(default_factory=list)


class ReplayGuard:
    """Persistent state for anti-replay (workflow §7.1)."""

    def __init__(self) -> None:
        # (request_id, node_id, session_id, counter)
        self._seen_counters: set[tuple[str, str, str, int]] = set()
        self._seen_nonces: set[str] = set()
        self._lock = threading.Lock()

    def check_and_record(self, link: Link, request_id: str = "") -> bool:
        """
        Return False if this link was already seen (=> replay); otherwise record
        it and return True. Two independent signals:

          * nonce reuse — the nonce is inside the signed core and unique per
            link, so a replayed link necessarily repeats one;
          * counter-tuple reuse — counters restart at 0 for every request, so
            the tuple is scoped by request_id: one long-lived guard can serve
            many requests without flagging honest traffic, while re-submitting
            the same request replays both the request_id tuple and the nonces.
        """
        return self.check_and_record_chain(request_id, [link]) is None

    def check_and_record_chain(
        self,
        request_id: str,
        chain: list[Link],
    ) -> Link | None:
        """Atomically claim every link, returning the first replay conflict."""
        pending_counters: set[tuple[str, str, str, int]] = set()
        pending_nonces: set[str] = set()
        with self._lock:
            for link in chain:
                counter_key = (
                    request_id,
                    link.node_id,
                    link.session_id,
                    link.counter,
                )
                if (
                    counter_key in self._seen_counters
                    or counter_key in pending_counters
                    or link.nonce in self._seen_nonces
                    or link.nonce in pending_nonces
                ):
                    return link
                pending_counters.add(counter_key)
                pending_nonces.add(link.nonce)
            self._seen_counters.update(pending_counters)
            self._seen_nonces.update(pending_nonces)
        return None


class ReplayProtection(Protocol):
    """Storage-independent atomic replay-claim contract."""

    def check_and_record_chain(
        self,
        request_id: str,
        chain: list[Link],
    ) -> Link | None: ...


def verify_chain(
    request_id: str,
    chain: list[Link],
    *,
    policy: VerificationPolicy,
    registry: Registry,
    bundle: AttestationBundle,
    service_pub: Any,
    expected_challenge: str,
    replay: ReplayProtection,
) -> Verdict:
    """
    TODO — implement the 6 checks (workflow §7.2), in order, stop at first FAIL:

      1. SESSION   : all trusted-route nodes have a valid token bound to the
                     expected challenge, session, measurement, and registry key;
                     every link references that session -> BAD_SESSION otherwise
      2. SIGNATURE : for each link, crypto.verify(registry.public_key(node_id),
                     canonical(link.core()), link.signature); unknown node => FORGED
      3. CHAINING  : exact trusted topology, consecutive counters, and
                     link[i].prev_link_hash == link[i-1].digest()
                     -> CHAIN_BROKEN @i
      4. CONTINUITY: link[i].input_hash == link[i-1].output_hash    -> TAMPER_HOP @(i-1->i)
      5. POLICY    : for node_id in policy.forwarder_ids: input_hash == output_hash
                     -> else NODE_TAMPER @node_id   (its signature = non-repudiable proof)
      6. REPLAY    : atomically claim every link in the chain
                     -> else REPLAY @first conflicting node

    On success return Verdict(request_id, ok=True). On failure set reason,
    culprit, and evidence (the offending link.core()).
    """
    # 1. SESSION — the challenge is verifier-owned; the incoming bundle cannot
    #    choose it. Every trusted-route node must have exactly one valid token.
    if (
        not expected_challenge
        or bundle.challenge != expected_challenge
        or not bundle.session_id
    ):
        return Verdict(
            request_id, ok=False, reason=BAD_SESSION,
            culprit="session",
            evidence=[{
                "attestation_error": "challenge or bundle session mismatch",
                "bundle_session_id": bundle.session_id,
            }],
        )

    token_by_node = {token.node_id: token for token in bundle.tokens}
    actual_token_nodes = tuple(token.node_id for token in bundle.tokens)
    if (
        len(token_by_node) != len(bundle.tokens)
        or set(token_by_node) != set(policy.expected_nodes)
    ):
        return Verdict(
            request_id, ok=False, reason=BAD_SESSION,
            culprit="session",
            evidence=[{
                "attestation_error": "token set does not match trusted route",
                "expected_nodes": list(policy.expected_nodes),
                "token_nodes": list(actual_token_nodes),
            }],
        )

    for node_id in policy.expected_nodes:
        token = token_by_node[node_id]
        node_pub = registry.public_key(node_id)
        token_valid = (
            token.session_id == bundle.session_id
            and token.challenge == bundle.challenge
            and node_pub is not None
            and token.key_fingerprint == crypto.public_key_id(node_pub)
            and AttestationService.verify_token(token, service_pub)
        )
        if not token_valid:
            return Verdict(
                request_id, ok=False, reason=BAD_SESSION,
                culprit="session",
                evidence=[{
                    "attestation_error": f"invalid token for {node_id}",
                    "token": token.core(),
                }],
            )

    for link in chain:
        if not session_binding_ok(bundle, link.session_id):
            return Verdict(
                request_id, ok=False, reason=BAD_SESSION,
                culprit="session",
                evidence=[{
                    "attestation_error": "link session mismatch",
                    "link": link.core(),
                }],
            )

    # 2. SIGNATURE — each link signed by a key known to the registry.
    for link in chain:
        pub = registry.public_key(link.node_id)
        if pub is None or not crypto.verify(
            pub, crypto.canonical(link.core()), link.signature
        ):
            return Verdict(
                request_id, ok=False, reason=FORGED,
                culprit=link.node_id, evidence=[link.core()],
                culprit_nodes=[link.node_id],
            )

    # 3. CHAINING — structure first, then hash pointers. An empty chain proves
    #    nothing; a chain not anchored at a genesis link means the client's
    #    commitment to the original payload was stripped; a counter gap means a
    #    link was dropped even if the surviving pairs still point at each other.
    if not chain:
        return Verdict(
            request_id, ok=False, reason=CHAIN_BROKEN,
            culprit="chain", evidence=[],
        )
    genesis = chain[0]
    if (
        genesis.prev_link_hash is not None
        or genesis.input_hash is not None
        or genesis.counter != 0
    ):
        return Verdict(
            request_id, ok=False, reason=CHAIN_BROKEN,
            culprit=genesis.node_id, evidence=[genesis.core()],
            culprit_nodes=[genesis.node_id],
        )
    for i in range(1, len(chain)):
        if (
            chain[i].counter != chain[i - 1].counter + 1
            or chain[i].prev_link_hash != chain[i - 1].digest()
        ):
            hop = f"{chain[i - 1].node_id}->{chain[i].node_id}"
            return Verdict(
                request_id, ok=False, reason=CHAIN_BROKEN,
                culprit=hop, evidence=[chain[i - 1].core(), chain[i].core()],
                culprit_nodes=[chain[i - 1].node_id, chain[i].node_id],
            )
    actual_nodes = tuple(link.node_id for link in chain)
    if actual_nodes != policy.expected_nodes:
        return Verdict(
            request_id, ok=False, reason=CHAIN_BROKEN,
            culprit="route",
            evidence=[{
                "expected_nodes": list(policy.expected_nodes),
                "actual_nodes": list(actual_nodes),
            }],
        )

    # 4. CONTINUITY — what a node received equals what the previous node sent.
    #    Genesis (i=0) has input_hash=None, so continuity starts at i=1.
    for i in range(1, len(chain)):
        if chain[i].input_hash != chain[i - 1].output_hash:
            hop = f"{chain[i - 1].node_id}->{chain[i].node_id}"
            return Verdict(
                request_id, ok=False, reason=TAMPER_HOP,
                culprit=hop, evidence=[chain[i - 1].core(), chain[i].core()],
                culprit_nodes=[chain[i - 1].node_id, chain[i].node_id],
            )

    # 5. POLICY — a pure forwarder must not change the payload.
    #    input != output on a forwarder is non-repudiable proof IT tampered.
    for link in chain:
        if (
            link.node_id in policy.forwarder_ids
            and link.input_hash != link.output_hash
        ):
            return Verdict(
                request_id, ok=False, reason=NODE_TAMPER,
                culprit=link.node_id, evidence=[link.core()],
                culprit_nodes=[link.node_id],
            )

    # 6. REPLAY — no request-scoped counter tuple or nonce may repeat.
    replayed = replay.check_and_record_chain(request_id, chain)
    if replayed is not None:
        return Verdict(
            request_id, ok=False, reason=REPLAY,
            culprit=replayed.node_id, evidence=[replayed.core()],
            culprit_nodes=[replayed.node_id],
        )

    return Verdict(request_id, ok=True)
