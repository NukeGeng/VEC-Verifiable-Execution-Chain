"""
test_chain.py — the signed execution chain (frozen module).

The honest path must satisfy every invariant the verifier later relies on:
valid signatures, hash chaining, continuity, and forwarder policy.
"""

from __future__ import annotations

from vec import crypto
from vec.chain import Identity, Node, build_chain

PAYLOAD = {"action": "transfer", "to": "alice", "amount": 100}


def _honest_chain():
    ids = {name: Identity.create(name) for name in ("client", "middle", "backend")}
    client = Node(ids["client"], is_forwarder=False)
    middle = Node(ids["middle"], is_forwarder=True)
    backend = Node(ids["backend"], is_forwarder=False)
    result = build_chain(client, [middle, backend], PAYLOAD, session_id="s1")
    return ids, result


def test_all_signatures_valid() -> None:
    """Every link is signed by the private key of the node that emitted it."""
    ids, result = _honest_chain()
    for link in result.links:
        pub = ids[link.node_id].public_key
        assert crypto.verify(pub, crypto.canonical(link.core()), link.signature)


def test_prev_link_hash_chains_consecutive_links() -> None:
    """Each link points at the digest of its predecessor; genesis points nowhere."""
    _, result = _honest_chain()
    links = result.links

    assert links[0].prev_link_hash is None  # genesis
    for i in range(1, len(links)):
        assert links[i].prev_link_hash == links[i - 1].digest()


def test_continuity_holds_on_honest_path() -> None:
    """What each node received equals what the previous node sent."""
    _, result = _honest_chain()
    links = result.links
    for i in range(1, len(links)):
        assert links[i].input_hash == links[i - 1].output_hash


def test_forwarder_input_equals_output() -> None:
    """A pure forwarder (middle) does not change the payload."""
    _, result = _honest_chain()
    assert "middle" in result.forwarder_ids
    middle = next(link for link in result.links if link.node_id == "middle")
    assert middle.input_hash == middle.output_hash


def test_genesis_commits_to_original_payload() -> None:
    """The genesis output_hash commits to the original payload under the client."""
    _, result = _honest_chain()
    genesis = result.links[0]
    assert genesis.node_id == "client"
    assert genesis.input_hash is None
    assert genesis.output_hash == crypto.hash_payload(PAYLOAD)
