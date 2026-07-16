"""
test_ai_acceptance.py — AI layer acceptance + one-way boundary (Day 12).

Asserts the full advisory pipeline produces results, and enforces the sacred
boundary: data flows provable-core -> AI only. vec_ai never writes/edits the log
or the Verdict/AnomalyEvent, and vec/ never imports vec_ai.
"""

from __future__ import annotations

import pathlib

from vec import crypto
from vec.log_service import TransparencyLog

from vec_ai.pipeline import analyze, load_anomaly_events
from vec_ai.synth import generate_stream

VEC_DIR = pathlib.Path(__file__).resolve().parent.parent / "vec"
VEC_AI_DIR = pathlib.Path(__file__).resolve().parent.parent / "vec_ai"


def test_full_pipeline_produces_findings_campaigns_report() -> None:
    result = analyze(generate_stream())
    assert result.findings
    assert result.campaigns
    assert result.report.strip()
    assert any(f.flagged and f.node == "middle" for f in result.findings)


def test_analyze_is_read_only_on_the_log() -> None:
    """Reading + analysing incidents must not mutate the transparency log."""
    priv, _ = crypto.generate_keypair()
    log = TransparencyLog(priv)
    log.append_record({"type": "anomaly", "request_id": "r1",
                       "reason": "NODE_TAMPER", "culprit": "middle", "time": 1.0})
    log.append_record({"type": "anomaly", "request_id": "r2",
                       "reason": "FORGED", "culprit": "evil", "time": 2.0})
    # An envelope-like record that HAPPENS to carry a 'reason' key must NOT be
    # ingested as a proven incident (explicit type tag, not duck-typing).
    log.append_record({"request_id": "r3", "reason": "looks-like-one",
                       "payload": {"x": 1}})

    before_len, before_root = len(log.tree), log.current_root()
    events = load_anomaly_events(log)
    analyze(events)

    assert len(log.tree) == before_len
    assert log.current_root() == before_root
    assert len(events) == 2  # r3 (untyped) is excluded


def test_vec_core_never_imports_vec_ai() -> None:
    """Dependency direction is one-way: the provable core ignores vec_ai."""
    for path in VEC_DIR.glob("*.py"):
        src = path.read_text(encoding="utf-8")
        assert "vec_ai" not in src, f"{path.name} must not reference vec_ai"


def test_vec_ai_never_creates_verdicts_or_events() -> None:
    """vec_ai must not IMPORT the verdict/anomaly producers to judge anything."""
    for path in VEC_AI_DIR.glob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not (stripped.startswith("import ") or stripped.startswith("from ")):
                continue  # skip prose/docstrings that merely name the modules
            assert "vec.verifier" not in stripped, f"{path.name}: {stripped}"
            assert "vec.incident" not in stripped, f"{path.name}: {stripped}"
