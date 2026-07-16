"""Trusted verification policy for route and node-role enforcement."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class VerificationPolicy:
    """Immutable verifier-owned policy; never construct it from an envelope."""

    expected_nodes: tuple[str, ...]
    forwarder_ids: frozenset[str] = field(default_factory=frozenset)
    transformer_ids: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.expected_nodes:
            raise ValueError("verification policy requires at least one node")
        if any(not isinstance(node, str) or not node for node in self.expected_nodes):
            raise ValueError("expected node ids must be non-empty strings")
        if len(set(self.expected_nodes)) != len(self.expected_nodes):
            raise ValueError("expected route must not contain duplicate nodes")
        route_nodes = set(self.expected_nodes)
        unknown_roles = (self.forwarder_ids | self.transformer_ids) - route_nodes
        if unknown_roles:
            names = ", ".join(sorted(unknown_roles))
            raise ValueError(f"node roles are not in expected route: {names}")
        overlap = self.forwarder_ids & self.transformer_ids
        if overlap:
            names = ", ".join(sorted(overlap))
            raise ValueError(f"nodes have conflicting roles: {names}")
        declared = self.forwarder_ids | self.transformer_ids
        expected_roles = route_nodes - {self.expected_nodes[0]}
        if declared != expected_roles:
            missing = expected_roles - declared
            extra = declared - expected_roles
            details = []
            if missing:
                details.append(f"missing roles: {', '.join(sorted(missing))}")
            if extra:
                details.append(f"genesis cannot have a role: {', '.join(sorted(extra))}")
            raise ValueError("; ".join(details))
