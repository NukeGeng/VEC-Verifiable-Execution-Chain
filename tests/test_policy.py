"""Trusted verification-policy validation."""

from __future__ import annotations

import pytest

from vec.policy import VerificationPolicy


def test_valid_policy_is_immutable() -> None:
    policy = VerificationPolicy(
        expected_nodes=("client", "middle", "backend"),
        forwarder_ids=frozenset({"middle"}),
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
