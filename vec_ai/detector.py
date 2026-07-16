"""
detector.py — ML anomaly scoring + campaign correlation (Day 9).

Consumes incident dicts {request_id, reason, culprit, time} that the verifier has
ALREADY proven, and produces advisory rankings:

  * build_features:      per (node, time-window) feature rows.
  * IncidentDetector:    IsolationForest + robust z-score, flags on CONSENSUS
                         (few false positives).
  * correlate_campaigns: groups a culprit's incidents into attack campaigns.

BOUNDARY: this file only READS event dicts. It never imports vec.verifier /
vec.incident to create incidents, and never edits a Verdict/AnomalyEvent.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

# Fixed reason order so feature vectors are comparable across rows. Must cover
# every code incident.ACTIONS knows, incl. LOG_TAMPER (operator compromise).
REASONS = [
    "NODE_TAMPER", "TAMPER_HOP", "FORGED", "REPLAY", "CHAIN_BROKEN",
    "BAD_SESSION", "LOG_TAMPER",
]
SUB_BUCKET_SECONDS = 60.0


def _culprit_nodes(culprit: Any) -> list[str]:
    """
    Node ids implicated by a culprit label. Hop culprits like "middle->backend"
    implicate both end nodes (workflow §8.1: investigate both ends) — without
    this split, one attacker's incidents would scatter across pseudo-nodes and
    dilute below the flagging thresholds.
    """
    if not culprit:
        return ["unknown"]
    return [part for part in str(culprit).split("->") if part] or ["unknown"]


# --------------------------------------------------------------------------- #
# Features
# --------------------------------------------------------------------------- #

@dataclass
class FeatureRow:
    node: str
    window_start: float
    counts: dict[str, int]
    total: int
    entropy: float
    burst: int

    def vector(self) -> list[float]:
        """[count per reason...] + [total, entropy, burst]."""
        return (
            [float(self.counts.get(r, 0)) for r in REASONS]
            + [float(self.total), self.entropy, float(self.burst)]
        )

    @property
    def dominant_reason(self) -> str:
        if not self.counts:
            return ""
        return max(self.counts.items(), key=lambda kv: kv[1])[0]


def _entropy(counts: dict[str, int]) -> float:
    """Shannon entropy (bits) of the reason distribution — reason diversity."""
    total = sum(counts.values())
    if total == 0:
        return 0.0
    h = 0.0
    for c in counts.values():
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


def build_features(
    events: list[dict[str, Any]], window_seconds: float = 300.0
) -> list[FeatureRow]:
    """Group incidents per (node, time window) into feature rows."""
    buckets: dict[tuple[str, float], list[dict[str, Any]]] = {}
    for ev in events:
        window_start = math.floor(ev["time"] / window_seconds) * window_seconds
        for node in _culprit_nodes(ev.get("culprit")):
            buckets.setdefault((node, window_start), []).append(ev)

    rows: list[FeatureRow] = []
    for (node, window_start), group in buckets.items():
        counts: dict[str, int] = {}
        sub: dict[float, int] = {}
        for ev in group:
            counts[ev["reason"]] = counts.get(ev["reason"], 0) + 1
            sb = math.floor(ev["time"] / SUB_BUCKET_SECONDS)
            sub[sb] = sub.get(sb, 0) + 1
        rows.append(FeatureRow(
            node=node,
            window_start=window_start,
            counts=counts,
            total=len(group),
            entropy=_entropy(counts),
            burst=max(sub.values()) if sub else 0,
        ))
    return rows


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #

@dataclass
class NodeFinding:
    node: str
    window_start: float
    total: int
    suspicion: float      # 0..1 from IsolationForest
    z_robust: float       # robust z-score on incident volume
    flagged: bool
    dominant_reason: str


class IncidentDetector:
    """IsolationForest + robust-z consensus detector (offline, deterministic)."""

    def __init__(self, random_state: int = 0) -> None:
        self._random_state = random_state

    def fit_detect(
        self, rows: list[FeatureRow], z_threshold: float = 3.5
    ) -> list[NodeFinding]:
        if not rows:
            return []

        X = np.array([r.vector() for r in rows], dtype=float)
        totals = X[:, len(REASONS)]  # the 'total' column

        # ML: IsolationForest, invert scores (outliers -> high), min-max to 0..1.
        forest = IsolationForest(random_state=self._random_state)
        forest.fit(X)
        raw = -forest.score_samples(X)
        lo, hi = raw.min(), raw.max()
        suspicion = (raw - lo) / (hi - lo) if hi > lo else np.zeros_like(raw)

        # Statistics: robust z-score on incident volume (MAD-based, std fallback).
        median = np.median(totals)
        mad = np.median(np.abs(totals - median))
        if mad > 1e-9:
            z = 0.6745 * (totals - median) / mad
        else:
            std = totals.std()
            z = (totals - totals.mean()) / std if std > 1e-9 else np.zeros_like(totals)

        findings: list[NodeFinding] = []
        for i, row in enumerate(rows):
            susp = float(suspicion[i])
            zr = float(z[i])
            # Flag only on CONSENSUS -> keeps false positives low.
            flagged = (susp >= 0.7 and zr >= 2.5) or zr >= z_threshold
            findings.append(NodeFinding(
                node=row.node,
                window_start=row.window_start,
                total=row.total,
                suspicion=susp,
                z_robust=zr,
                flagged=flagged,
                dominant_reason=row.dominant_reason,
            ))

        findings.sort(
            key=lambda f: (f.flagged, f.suspicion, f.z_robust), reverse=True
        )
        return findings


# --------------------------------------------------------------------------- #
# Campaign correlation
# --------------------------------------------------------------------------- #

@dataclass
class Campaign:
    culprit: str
    dominant_reason: str
    start: float
    end: float
    count: int
    severity: str
    request_ids: list[str] = field(default_factory=list)


def _severity(count: int) -> str:
    if count >= 10:
        return "high"
    if count >= 5:
        return "medium"
    return "low"


def correlate_campaigns(
    events: list[dict[str, Any]],
    max_gap_seconds: float = 120.0,
    min_size: int = 3,
) -> list[Campaign]:
    """Group a culprit's incidents (gaps <= max_gap) into attack campaigns."""
    by_culprit: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        for node in _culprit_nodes(ev.get("culprit")):
            by_culprit.setdefault(node, []).append(ev)

    campaigns: list[Campaign] = []
    for culprit, group in by_culprit.items():
        group.sort(key=lambda e: e["time"])
        run: list[dict[str, Any]] = []

        def flush() -> None:
            if len(run) >= min_size:
                reasons: dict[str, int] = {}
                for e in run:
                    reasons[e["reason"]] = reasons.get(e["reason"], 0) + 1
                dominant = max(reasons.items(), key=lambda kv: kv[1])[0]
                campaigns.append(Campaign(
                    culprit=culprit,
                    dominant_reason=dominant,
                    start=run[0]["time"],
                    end=run[-1]["time"],
                    count=len(run),
                    severity=_severity(len(run)),
                    request_ids=[e["request_id"] for e in run],
                ))

        for ev in group:
            if run and ev["time"] - run[-1]["time"] > max_gap_seconds:
                flush()
                run = []
            run.append(ev)
        flush()

    campaigns.sort(key=lambda c: c.count, reverse=True)
    return campaigns
