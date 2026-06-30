"""
chain.py — The Verifiable Execution Chain itself.

CORE IDEA
---------
A request flows:  client -> middle server -> backend server.
At every hop, the node that handles the request emits a *Link*: a small piece of
signed metadata describing what it received and what it forwarded:

    Link = {
        node_id:        who am I
        prev_link_hash: hash of the previous link  (chains links together)
        input_hash:     hash of the payload I RECEIVED
        output_hash:    hash of the payload I claim I FORWARDED
        counter:        monotonic position in the chain (anti-replay / anti-drop)
        nonce:          random freshness value       (anti-replay)
        timestamp:      when
    }
    signature = Ed25519_sign(node_private_key, canonical(Link))

The client emits the genesis link (input_hash = None, output_hash = hash(original)).
This anchors the ORIGINAL request under the client's key, so nothing downstream
can rewrite history about what was originally sent.

WHY THIS LETS US SAY "WHICH NODE MODIFIED IT"
---------------------------------------------
Two independent checks (implemented in verifier.py):

  (1) Continuity:  link[i].input_hash == link[i-1].output_hash
      "What node i says it received must equal what node i-1 says it sent."
      If a node tampers and LIES about it (signs the old output_hash), the lie
      surfaces as a break between that node and the next one.

  (2) Forwarder policy:  for nodes that are pure proxies (must not change the
      payload), input_hash MUST equal output_hash.
      If a node tampers and is HONEST about it (signs the new output_hash), the
      chain stays continuous, but input_hash != output_hash on that node — and
      its own signature proves IT did the change (non-repudiation).

Either way, tampering is localized to a specific node or a specific hop, with a
signature that node cannot disown.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import crypto


# --------------------------------------------------------------------------- #
# Identities & the public-key registry
# --------------------------------------------------------------------------- #

@dataclass
class Identity:
    """A node's name plus its Ed25519 keypair."""
    name: str
    private_key: Ed25519PrivateKey
    public_key: Ed25519PublicKey

    @classmethod
    def create(cls, name: str) -> "Identity":
        priv, pub = crypto.generate_keypair()
        return cls(name=name, private_key=priv, public_key=pub)


class Registry:
    """
    Maps node_id -> public key. A verifier only trusts links signed by keys in
    here. An "unknown node" (key not in the registry) is automatically suspect.
    """

    def __init__(self) -> None:
        self._keys: dict[str, Ed25519PublicKey] = {}

    def register(self, identity: Identity) -> None:
        self._keys[identity.name] = identity.public_key

    def public_key(self, node_id: str) -> Optional[Ed25519PublicKey]:
        return self._keys.get(node_id)


# --------------------------------------------------------------------------- #
# The Link
# --------------------------------------------------------------------------- #

@dataclass
class Link:
    node_id: str
    prev_link_hash: Optional[str]
    input_hash: Optional[str]
    output_hash: str
    session_id: str
    counter: int
    nonce: str
    timestamp: float
    signature: str = ""

    def core(self) -> dict[str, Any]:
        """The signed portion of the link (everything except the signature)."""
        return {
            "node_id": self.node_id,
            "prev_link_hash": self.prev_link_hash,
            "input_hash": self.input_hash,
            "output_hash": self.output_hash,
            "session_id": self.session_id,
            "counter": self.counter,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
        }

    def digest(self) -> str:
        """
        Hash of the WHOLE link (core + signature). The next link's
        prev_link_hash points here, so removing/reordering/forging any link
        breaks the hash pointer of its successor.
        """
        return crypto.sha256_hex(crypto.canonical(self.core()) + self.signature.encode())

    def to_record(self) -> dict[str, Any]:
        """Serializable form (used by the transparency log)."""
        return {**self.core(), "signature": self.signature}


# --------------------------------------------------------------------------- #
# Nodes
# --------------------------------------------------------------------------- #

class Node:
    """
    A participant in the chain.

    transform:      optional function payload_in -> payload_out. A pure
                    forwarder leaves it None (it must not alter the payload).
    honest_report:  if False, the node LIES in its link: it signs output_hash =
                    hash(payload_in) while actually forwarding a modified payload.
                    Used to demonstrate the "silent tamper" detection path.
    is_forwarder:   policy flag. True => this node is not allowed to change the
                    payload, so the verifier enforces input_hash == output_hash.
    """

    def __init__(
        self,
        identity: Identity,
        transform: Optional[Callable[[Any], Any]] = None,
        honest_report: bool = True,
        is_forwarder: bool = True,
    ) -> None:
        self.identity = identity
        self.transform = transform
        self.honest_report = honest_report
        self.is_forwarder = is_forwarder

    @property
    def name(self) -> str:
        return self.identity.name

    def handle(
        self, payload_in: Any, prev_link: Optional[Link], counter: int, session_id: str
    ) -> tuple[Any, Link]:
        """Process an incoming payload and emit (payload_out, signed Link)."""
        payload_out = self.transform(payload_in) if self.transform else payload_in

        input_hash = crypto.hash_payload(payload_in)
        # A lying node reports the ORIGINAL as its output while forwarding the
        # modified payload downstream.
        reported = payload_in if not self.honest_report else payload_out
        output_hash = crypto.hash_payload(reported)

        link = Link(
            node_id=self.name,
            prev_link_hash=prev_link.digest() if prev_link else None,
            input_hash=input_hash,
            output_hash=output_hash,
            session_id=session_id,
            counter=counter,
            nonce=crypto.new_nonce(),
            timestamp=time.time(),
        )
        link.signature = crypto.sign(
            self.identity.private_key, crypto.canonical(link.core())
        )
        return payload_out, link


# --------------------------------------------------------------------------- #
# Building a full request chain
# --------------------------------------------------------------------------- #

@dataclass
class ChainResult:
    original_payload: Any
    delivered_payload: Any          # what the backend actually received
    links: list[Link] = field(default_factory=list)
    # which node_ids are pure forwarders (policy: must not modify payload)
    forwarder_ids: set[str] = field(default_factory=set)
    request_id: str = ""
    session_id: str = ""


@dataclass
class Envelope:
    """
    The on-the-wire request envelope (workflow §5.1). The proof `chain` grows by
    one Link at each hop; the application `payload` is what actually gets
    forwarded/executed.
    """
    request_id: str
    session_id: str
    payload: Any
    chain: list[Link] = field(default_factory=list)

    def to_record(self) -> dict[str, Any]:
        """Serializable log record (workflow §6, the leaf content)."""
        return {
            "request_id": self.request_id,
            "session_id": self.session_id,
            "chain": [link.to_record() for link in self.chain],
        }


def build_chain(
    client: Node,
    hops: list[Node],
    payload: Any,
    session_id: str,
    request_id: str = "",
) -> ChainResult:
    """
    Run a request through: client (genesis) -> each hop in order.

    The client emits a genesis link committing to the ORIGINAL payload. Every
    subsequent node emits a link describing its hop. Returns the full chain plus
    the payload that was actually delivered at the end.
    """
    request_id = request_id or crypto.new_nonce()

    # --- Genesis: client commits to the original request ---
    genesis = Link(
        node_id=client.name,
        prev_link_hash=None,
        input_hash=None,
        output_hash=crypto.hash_payload(payload),
        session_id=session_id,
        counter=0,
        nonce=crypto.new_nonce(),
        timestamp=time.time(),
    )
    genesis.signature = crypto.sign(
        client.identity.private_key, crypto.canonical(genesis.core())
    )

    links = [genesis]
    forwarder_ids = {n.name for n in hops if n.is_forwarder}

    current_payload = payload
    prev_link = genesis
    counter = 1
    for node in hops:
        current_payload, link = node.handle(
            current_payload, prev_link, counter, session_id
        )
        links.append(link)
        prev_link = link
        counter += 1

    return ChainResult(
        original_payload=payload,
        delivered_payload=current_payload,
        links=links,
        forwarder_ids=forwarder_ids,
        request_id=request_id,
        session_id=session_id,
    )
