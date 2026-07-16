"""
pipeline.py — orchestration: log -> features -> detect -> correlate -> explain (Day 11).

This is where the AI layer connects to the REAL provable core: it READS
AnomalyEvents that verifier + incident already wrote to the transparency log.

BOUNDARY: read-only. It imports vec.log_service only to READ; it never writes to
the log, and never creates/edits a Verdict or AnomalyEvent.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vec.log_service import TransparencyLog

from .detector import (
    Campaign,
    IncidentDetector,
    NodeFinding,
    build_features,
    correlate_campaigns,
)
from .explainer import explain


@dataclass
class AnalysisResult:
    findings: list[NodeFinding]
    campaigns: list[Campaign]
    report: str


def load_anomaly_events(log: TransparencyLog) -> list[dict[str, Any]]:
    """
    Read AnomalyEvent records (tagged "type": "anomaly" by
    AnomalyEvent.to_record) from the log and map them to the incident dicts the
    detector consumes. READ-ONLY.
    """
    events: list[dict[str, Any]] = []
    tree = log.tree
    for i in range(len(tree)):
        record = tree.get_record(i)
        if isinstance(record, dict) and record.get("type") == "anomaly":
            events.append({
                "request_id": record.get("request_id", "?"),
                "reason": record["reason"],
                "culprit": record.get("culprit"),
                "time": record.get("time", 0.0),
            })
    return events


def analyze(
    events: list[dict[str, Any]], window_seconds: float = 300.0
) -> AnalysisResult:
    """Run the full advisory analysis over proven incident events."""
    rows = build_features(events, window_seconds=window_seconds)
    findings = IncidentDetector().fit_detect(rows)
    campaigns = correlate_campaigns(events)
    report = explain(findings, campaigns)
    return AnalysisResult(findings=findings, campaigns=campaigns, report=report)
