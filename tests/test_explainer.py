"""
test_explainer.py — AI explainer (Day 10). No network required.

Verifies the offline template, graceful degradation without an API key, and that
the prompt contains ONLY the given facts (no fabricated nodes).
"""

from __future__ import annotations

from vec_ai.detector import Campaign, NodeFinding
from vec_ai.explainer import build_report_prompt, explain, template_fallback


def _findings() -> list[NodeFinding]:
    return [
        NodeFinding(
            node="middle", window_start=4000.0, total=22, suspicion=0.95,
            z_robust=6.1, flagged=True, dominant_reason="NODE_TAMPER",
        ),
    ]


def _campaigns() -> list[Campaign]:
    return [
        Campaign(
            culprit="middle", dominant_reason="NODE_TAMPER", start=4000.0,
            end=4132.0, count=22, severity="high", request_ids=["atk-1"],
        ),
    ]


def test_template_fallback_mentions_middle_and_high() -> None:
    report = template_fallback(_findings(), _campaigns())
    assert "middle" in report
    assert "high" in report


def test_explain_uses_template_without_api_key(monkeypatch) -> None:
    """No ANTHROPIC_API_KEY -> deterministic offline template (no network)."""
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    report = explain(_findings(), _campaigns())
    assert report == template_fallback(_findings(), _campaigns())
    assert "ADVISORY" in report


def test_prompt_contains_only_given_facts() -> None:
    """The prompt must not introduce nodes that were not in the inputs."""
    prompt = build_report_prompt(_findings(), _campaigns())
    assert "middle" in prompt
    # Nodes never supplied must not appear.
    assert "backend" not in prompt
    assert "proxy-" not in prompt


def test_no_findings_no_campaigns_is_safe() -> None:
    """Empty inputs still produce a valid, non-accusatory report."""
    report = template_fallback([], [])
    assert "No node" in report
    assert "No correlated campaigns" in report
