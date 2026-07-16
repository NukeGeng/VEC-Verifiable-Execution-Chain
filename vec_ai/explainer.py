"""
explainer.py — human-readable incident report (Day 10).

Turns proven, ranked facts into a SOC-style summary. Two backends:
  * Claude (anthropic SDK) when ANTHROPIC_API_KEY is set;
  * a deterministic offline template otherwise (graceful degradation).

BOUNDARY: the LLM only summarises the facts it is GIVEN. It never assigns blame
beyond what the verifier already proved, and never invents nodes/data.
"""

from __future__ import annotations

import os
from typing import Any

from .detector import Campaign, NodeFinding

# A current, valid Claude model; override per call or via ANTHROPIC_MODEL.
DEFAULT_MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5")


def build_report_prompt(
    findings: list[NodeFinding], campaigns: list[Campaign]
) -> str:
    """Build a facts-only prompt. Contains nothing outside the given inputs."""
    lines: list[str] = [
        "You are a SOC analyst assistant for the VEC transparency system.",
        "Use ONLY the structured facts below. Do NOT invent nodes, numbers, or",
        "events. These incidents were already PROVEN cryptographically by the",
        "verifier; your job is triage: summarise the threat, rank nodes by risk,",
        "and recommend SOC actions. Never assign blame beyond these facts.",
        "",
        "FLAGGED NODES (from ML + statistics):",
    ]
    flagged = [f for f in findings if f.flagged]
    if not flagged:
        lines.append("  (none flagged)")
    for f in flagged:
        lines.append(
            f"  - node={f.node} incidents={f.total} "
            f"suspicion={f.suspicion:.2f} z={f.z_robust:.2f} "
            f"dominant_reason={f.dominant_reason}"
        )

    lines.append("")
    lines.append("CAMPAIGNS (correlated incident bursts):")
    if not campaigns:
        lines.append("  (none)")
    for c in campaigns:
        lines.append(
            f"  - culprit={c.culprit} reason={c.dominant_reason} "
            f"count={c.count} severity={c.severity} "
            f"window=[{c.start:.0f}s..{c.end:.0f}s]"
        )

    lines.append("")
    lines.append("Write a concise report: (1) threat summary, (2) ranked nodes,")
    lines.append("(3) recommended SOC actions. Mark this output as ADVISORY only.")
    return "\n".join(lines)


def explain_with_claude(prompt: str, model: str = DEFAULT_MODEL) -> str | None:
    """Call Claude to render the report. Returns None on any failure."""
    try:
        import anthropic

        client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY
        message = client.messages.create(
            model=model,
            max_tokens=800,
            messages=[{"role": "user", "content": prompt}],
        )
        parts = [
            block.text for block in message.content
            if getattr(block, "type", "") == "text"
        ]
        text = "".join(parts).strip()
        return text or None
    except Exception:
        return None


def template_fallback(
    findings: list[NodeFinding], campaigns: list[Campaign]
) -> str:
    """Deterministic offline summary — no network required."""
    lines: list[str] = ["=== VEC AI THREAT REPORT (offline template — ADVISORY) ==="]

    flagged = [f for f in findings if f.flagged]
    lines.append("")
    if flagged:
        lines.append(f"Flagged nodes ({len(flagged)}):")
        for f in flagged:
            lines.append(
                f"  * {f.node}: {f.total} incidents, suspicion={f.suspicion:.2f}, "
                f"z={f.z_robust:.2f}, mostly {f.dominant_reason}"
            )
    else:
        lines.append("No node crossed the consensus flagging threshold.")

    lines.append("")
    highs = [c for c in campaigns if c.severity == "high"]
    if campaigns:
        lines.append(f"Campaigns ({len(campaigns)}, {len(highs)} high severity):")
        for c in campaigns:
            lines.append(
                f"  * {c.culprit}: {c.count}x {c.dominant_reason} "
                f"(severity={c.severity})"
            )
    else:
        lines.append("No correlated campaigns.")

    lines.append("")
    lines.append("NOTE: advisory triage only — not cryptographic evidence.")
    return "\n".join(lines)


def explain(
    findings: list[NodeFinding],
    campaigns: list[Campaign],
    model: str = DEFAULT_MODEL,
) -> str:
    """Claude report if a key is present, else the offline template."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        text = explain_with_claude(build_report_prompt(findings, campaigns), model)
        if text:
            return text
    return template_fallback(findings, campaigns)
