"""
server.py — Flask visualizer for VEC (chain strip + Merkle log + AI panel).

The scenario logic lives in scenarios.py (shared with demo.py so the CLI and
the web UI always tell the same story); this file only serializes outcomes to
JSON. Reuses vec.* — no crypto/verification logic is re-implemented here.

Run:  python web/server.py   ->  http://127.0.0.1:5000   (offline, localhost only)
"""

from __future__ import annotations

import os
import sys
from dataclasses import asdict
from typing import Any

from flask import Flask, jsonify, send_from_directory

# Make the project root importable when run as `python web/server.py`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scenarios  # noqa: E402
from scenarios import Env  # noqa: E402
from vec import crypto  # noqa: E402
from vec.chain import Link  # noqa: E402
from vec.log_service import Checkpoint, TransparencyLog  # noqa: E402
from vec.merkle import MerkleLog  # noqa: E402
from vec.verifier import Verdict  # noqa: E402
from vec_ai.pipeline import AnalysisResult, analyze, load_anomaly_events  # noqa: E402
from vec_ai.synth import generate_stream  # noqa: E402

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="")

# One shared session environment; /api/reset swaps it atomically. Handlers take
# a local snapshot (env = ENV) so an in-flight request keeps a consistent view
# even if a reset lands mid-request.
ENV: Env = scenarios.bootstrap()

# The AI analysis is deterministic for a given input, so cache per
# (source, event count) instead of re-fitting the model (and re-calling the
# LLM, if a key is set) on every click.
_AI_CACHE: dict[tuple[str, int], dict[str, Any]] = {}
_AI_MIN_LIVE_EVENTS = 3


# --------------------------------------------------------------------------- #
# Serialization helpers
# --------------------------------------------------------------------------- #

def _link_record(env: Env, link: Link) -> dict[str, Any]:
    """Link.to_record() + a per-link signature flag + role for the frontend."""
    pub = env.reg.public_key(link.node_id)
    verified = pub is not None and crypto.verify(
        pub, crypto.canonical(link.core()), link.signature
    )
    rec = link.to_record()
    rec["verified"] = verified
    rec["role"] = link.node_id
    return rec


def _verdict_dict(v: Verdict) -> dict[str, Any]:
    return {
        "ok": v.ok, "reason": v.reason, "culprit": v.culprit,
        "culprit_nodes": v.culprit_nodes, "evidence": v.evidence,
    }


def _checkpoint_record(checkpoint: Checkpoint) -> dict[str, Any]:
    """Serialize the complete signed checkpoint for external verification."""
    return checkpoint.to_record()


def _log_state(env: Env) -> dict[str, Any]:
    """Current root + latest PUBLISHED checkpoint root (the signed anchor)."""
    current = env.log.current_root()
    checkpoint = env.log.latest_checkpoint
    published = checkpoint.root if checkpoint else None
    return {
        "root": current,
        "size": len(env.log),
        "published_root": published,
        "matches_checkpoint": published is None or current == published,
        "checkpoint": _checkpoint_record(checkpoint) if checkpoint else None,
    }


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #

@app.route("/")
def index() -> Any:
    """Serve the single-page visualizer."""
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/api/scenario/<int:n>")
def api_scenario(n: int) -> Any:
    """Run demo scenario n (1..5) and return its structured outcome."""
    env = ENV
    if n not in scenarios.SCENARIO_TITLES:
        return jsonify({"error": "scenario must be 1..5"}), 404
    outcome = scenarios.run_scenario(env, n)
    return jsonify({
        "scenario": n,
        "title": outcome.title,
        "payload": outcome.payload,
        "delivered": outcome.delivered,
        "chain": [_link_record(env, link) for link in outcome.links],
        "verdict": _verdict_dict(outcome.verdict),
        "log": _log_state(env),
        "log_demo": outcome.log_demo,
        "anomaly": outcome.anomaly.to_record() if outcome.anomaly else None,
    })


@app.route("/api/log")
def api_log() -> Any:
    """Shared transparency log: leaves + current root + published checkpoint."""
    env = ENV
    leaves = []
    for i in range(len(env.log)):
        rec = env.log.get_record(i)
        is_dict = isinstance(rec, dict)
        leaves.append({
            "index": i,
            "request_id": rec.get("request_id", "?") if is_dict else "?",
            "reason": rec.get("reason") if is_dict else None,
            "time": rec.get("time") if is_dict else None,
        })
    return jsonify({**_log_state(env), "leaves": leaves})


@app.route("/api/log/proof/<int:index>")
def api_log_proof(index: int) -> Any:
    """
    Inclusion proof verified against the PUBLISHED signed checkpoint root —
    not the recomputed live root — so a tampered leaf shows valid=false.
    """
    env = ENV
    if not (0 <= index < len(env.log)):
        return jsonify({"error": "index out of range"}), 404
    checkpoint = env.log.latest_checkpoint
    if checkpoint is None:
        return jsonify({"error": "no published checkpoint yet"}), 409

    record = env.log.get_record(index)
    proof = env.log.inclusion_proof(index, checkpoint.tree_size)
    anchor = checkpoint.root
    return jsonify({
        "index": index,
        "record": record,
        "proof": proof.to_record(),
        "checkpoint": _checkpoint_record(checkpoint),
        "root": anchor,
        "current_root": env.log.current_root(),
        "valid": MerkleLog.verify_inclusion(record, proof, anchor),
    })


@app.route("/api/log/consistency/<int:old_size>/<int:new_size>")
def api_log_consistency(old_size: int, new_size: int) -> Any:
    """Return and verify append-only proof between two published snapshots."""
    env = ENV
    if old_size > new_size:
        return jsonify({"error": "old size must not exceed new size"}), 400
    old = env.log.checkpoint_at_size(old_size)
    new = env.log.checkpoint_at_size(new_size)
    if old is None or new is None:
        return jsonify({"error": "checkpoint size not found"}), 404
    proof = env.log.consistency_proof(old_size, new_size)
    valid = TransparencyLog.verify_checkpoint_transition(
        old,
        new,
        proof,
        env.log.public_key,
        expected_log_id=env.log.log_id,
    )
    return jsonify({
        "old_checkpoint": _checkpoint_record(old),
        "new_checkpoint": _checkpoint_record(new),
        "proof": proof.to_record(),
        "valid": valid,
    })


@app.route("/api/ai/analyze")
def api_ai_analyze() -> Any:
    """
    AI META-analysis (advisory, NOT evidence) over AnomalyEvents the verifier
    already proved into the LIVE shared log. Falls back to a clearly labelled
    synthetic stream when the session has too few real incidents to analyze.
    """
    env = ENV
    events = load_anomaly_events(env.log)
    if len(events) >= _AI_MIN_LIVE_EVENTS:
        source = "live-log"
    else:
        source, events = "synthetic-demo", generate_stream()

    cache_key = (source, len(events))
    if cache_key not in _AI_CACHE:
        result: AnalysisResult = analyze(events)
        _AI_CACHE[cache_key] = {
            "findings": [asdict(f) for f in result.findings],
            "campaigns": [asdict(c) for c in result.campaigns],
            "report": result.report,
        }
    return jsonify({
        **_AI_CACHE[cache_key],
        "source": source,
        "event_count": len(events),
        "advisory": True,
    })


@app.route("/api/reset")
def api_reset() -> Any:
    """Rebuild the environment (fresh log) — a clean demo run."""
    global ENV
    ENV = scenarios.bootstrap()
    _AI_CACHE.clear()
    return jsonify({"ok": True, **_log_state(ENV)})


if __name__ == "__main__":
    # Bind to localhost only — never 0.0.0.0 (offline demo, no LAN exposure).
    app.run(host="127.0.0.1", port=5000, debug=False)
