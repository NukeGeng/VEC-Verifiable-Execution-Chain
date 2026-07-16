"""Trusted verification-policy validation."""

from __future__ import annotations

import pytest

from vec.policy import VerificationPolicy


def test_valid_policy_is_immutable() -> None:
    policy = VerificationPolicy(
        expected_nodes=("client", "middle", "backend"),
        forwarder_ids=frozenset({"middle"}),
        transformer_ids=frozenset({"backend"}),
    )

    assert policy.expected_nodes == ("client", "middle", "backend")
    with pytest.raises(AttributeError):
        policy.expected_nodes = ("evil",)  # type: ignore[misc]


@pytest.mark.parametrize(
    "nodes",
    [(), ("client", "client"), ("client", "")],
)
def test_invalid_expected_route_is_refused(nodes: tuple[str, ...]) -> None:
    with pytest.raises(ValueError):
        VerificationPolicy(expected_nodes=nodes)


def test_forwarder_must_belong_to_route() -> None:
    with pytest.raises(ValueError):
        VerificationPolicy(
            expected_nodes=("client", "backend"),
            forwarder_ids=frozenset({"middle"}),
        )


def test_every_non_genesis_node_requires_an_explicit_role() -> None:
    with pytest.raises(ValueError, match="missing roles: backend"):
        VerificationPolicy(
            expected_nodes=("client", "middle", "backend"),
            forwarder_ids=frozenset({"middle"}),
        )


def test_node_cannot_be_forwarder_and_transformer() -> None:
    with pytest.raises(ValueError, match="conflicting roles"):
        VerificationPolicy(
            expected_nodes=("client", "middle"),
            forwarder_ids=frozenset({"middle"}),
            transformer_ids=frozenset({"middle"}),
        )
