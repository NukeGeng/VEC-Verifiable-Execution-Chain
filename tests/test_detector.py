"""
test_detector.py — AI detector acceptance (Day 9).

Proves the ML layer separates a real attack campaign from background noise with
ZERO false positives, and that it only CONSUMES proven incidents (never imports
the provable core to create verdicts).
"""

from __future__ import annotations

from vec_ai.detector import (
    IncidentDetector,
    build_features,
    correlate_campaigns,
)
from vec_ai.synth import generate_stream


def test_only_middle_is_flagged_zero_false_positives() -> None:
    """Across noise + campaign, the only flagged node is the real attacker."""
    events = generate_stream(seed=1)
    rows = build_features(events)
    findings = IncidentDetector().fit_detect(rows)

    flagged = {f.node for f in findings if f.flagged}
    assert flagged == {"middle"}


def test_middle_finding_has_high_suspicion_and_z() -> None:
    """The middle finding stands out on both the ML and statistical axes."""
    events = generate_stream(seed=1)
    rows = build_features(events)
    findings = IncidentDetector().fit_detect(rows)

    middle = next(f for f in findings if f.node == "middle")
    assert middle.flagged is True
    assert middle.suspicion >= 0.7
    assert middle.z_robust >= 2.5
    assert middle.dominant_reason == "NODE_TAMPER"


def test_single_high_severity_campaign_on_middle() -> None:
    """Correlation yields exactly one high-severity NODE_TAMPER campaign."""
    events = generate_stream(seed=1)
    campaigns = correlate_campaigns(events)

    assert len(campaigns) == 1
    camp = campaigns[0]
    assert camp.culprit == "middle"
    assert camp.dominant_reason == "NODE_TAMPER"
    assert camp.severity == "high"


def test_hop_culprits_credit_both_end_nodes() -> None:
    """'middle->backend' incidents merge into middle's row, not a pseudo-node."""
    events = []
    for i in range(6):
        events.append({"request_id": f"a{i}", "reason": "NODE_TAMPER",
                       "culprit": "middle", "time": 10.0 + i})
    for i in range(6):
        events.append({"request_id": f"b{i}", "reason": "TAMPER_HOP",
                       "culprit": "middle->backend", "time": 20.0 + i})

    rows = build_features(events)
    nodes = {r.node for r in rows}
    assert "middle->backend" not in nodes  # no pseudo-node from the hop label
    middle = next(r for r in rows if r.node == "middle")
    assert middle.total == 12  # both attack styles land on the same attacker

    campaigns = correlate_campaigns(events, min_size=3)
    middle_camp = next(c for c in campaigns if c.culprit == "middle")
    assert middle_camp.count == 12
    assert middle_camp.severity == "high"


def test_log_tamper_reason_is_counted() -> None:
    """LOG_TAMPER has its own feature column (not silently dropped)."""
    from vec_ai.detector import REASONS

    assert "LOG_TAMPER" in REASONS
    events = [{"request_id": "r", "reason": "LOG_TAMPER",
               "culprit": "log-operator", "time": 1.0}]
    row = build_features(events)[0]
    assert row.counts["LOG_TAMPER"] == 1
    assert row.vector()[REASONS.index("LOG_TAMPER")] == 1.0
    assert row.dominant_reason == "LOG_TAMPER"


def test_ai_does_not_import_provable_core_to_judge() -> None:
    """BOUNDARY: the detector module never imports the verdict producers."""
    import pathlib

    import vec_ai.detector as det

    source = pathlib.Path(det.__file__).read_text(encoding="utf-8")
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "vec.verifier" not in stripped, stripped
            assert "vec.incident" not in stripped, stripped
