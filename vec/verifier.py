"""
verifier.py — Phase 4: the audit / verification engine.

WORKFLOW: VEC_Workflow.md §7  (this is the heart of "which node modified it").

The verifier runs SIX checks in order and STOPS at the first failure, returning
a Verdict that localizes the culprit. Reuse the logic proven in the smoke test.

>>> IMPLEMENT verify_chain(). The contract below is fixed. <<<
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from . import crypto
from .attestation import AttestationToken, AttestationService, session_binding_ok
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
        counter_key = (request_id, link.node_id, link.session_id, link.counter)
        if counter_key in self._seen_counters or link.nonce in self._seen_nonces:
            return False
        self._seen_counters.add(counter_key)
        self._seen_nonces.add(link.nonce)
        return True


def verify_chain(
    request_id: str,
    chain: list[Link],
    policy: VerificationPolicy,
    registry: Registry,
    token: AttestationToken,
    service_pub,
    replay: ReplayGuard,
) -> Verdict:
    """
    TODO — implement the 6 checks (workflow §7.2), in order, stop at first FAIL:

      1. SESSION   : AttestationService.verify(token, service_pub) AND
                     session_binding_ok(token, chain[i].session_id for all i)
                     -> else Verdict(reason=BAD_SESSION)
      2. SIGNATURE : for each link, crypto.verify(registry.public_key(node_id),
                     canonical(link.core()), link.signature); unknown node => FORGED
      3. CHAINING  : exact trusted topology, consecutive counters, and
                     link[i].prev_link_hash == link[i-1].digest()
                     -> CHAIN_BROKEN @i
      4. CONTINUITY: link[i].input_hash == link[i-1].output_hash    -> TAMPER_HOP @(i-1->i)
      5. POLICY    : for node_id in policy.forwarder_ids: input_hash == output_hash
                     -> else NODE_TAMPER @node_id   (its signature = non-repudiable proof)
      6. REPLAY    : replay.check_and_record(link) for every link  -> else REPLAY @node

    On success return Verdict(request_id, ok=True). On failure set reason,
    culprit, and evidence (the offending link.core()).
    """
    # 1. SESSION — attestation valid, not expired, and every link binds to it.
    if not AttestationService.verify(token, service_pub):
        return Verdict(
            request_id, ok=False, reason=BAD_SESSION,
            culprit="session", evidence=[token.core()],
        )
    for link in chain:
        if not session_binding_ok(token, link.session_id):
            return Verdict(
                request_id, ok=False, reason=BAD_SESSION,
                culprit="session", evidence=[link.core()],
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
    for link in chain:
        if not replay.check_and_record(link, request_id):
            return Verdict(
                request_id, ok=False, reason=REPLAY,
                culprit=link.node_id, evidence=[link.core()],
                culprit_nodes=[link.node_id],
            )

    return Verdict(request_id, ok=True)
