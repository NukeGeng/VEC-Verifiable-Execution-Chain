"""Trusted verification policy for route and node-role enforcement."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class VerificationPolicy:
    """Immutable verifier-owned policy; never construct it from an envelope."""

    expected_nodes: tuple[str, ...]
    forwarder_ids: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.expected_nodes:
            raise ValueError("verification policy requires at least one node")
        if any(not isinstance(node, str) or not node for node in self.expected_nodes):
            raise ValueError("expected node ids must be non-empty strings")
        if len(set(self.expected_nodes)) != len(self.expected_nodes):
            raise ValueError("expected route must not contain duplicate nodes")
        unknown_forwarders = self.forwarder_ids.difference(self.expected_nodes)
        if unknown_forwarders:
            names = ", ".join(sorted(unknown_forwarders))
            raise ValueError(f"forwarders are not in expected route: {names}")
