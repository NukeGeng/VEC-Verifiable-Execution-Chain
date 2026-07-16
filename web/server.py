"""Flask app factory for the VEC chain, log, and advisory-AI visualizer."""

from __future__ import annotations

import os
import sys
import threading
from dataclasses import asdict
from typing import Any

from flask import Flask, current_app, jsonify, send_from_directory

# Make the project root importable when run as `python web/server.py`.
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)

import scenarios  # noqa: E402
from scenarios import Env  # noqa: E402
from vec import crypto  # noqa: E402
from vec.chain import Link  # noqa: E402
from vec.log_service import Checkpoint, LogSnapshot, TransparencyLog  # noqa: E402
from vec.merkle import MerkleLog  # noqa: E402
from vec.storage import StaleStateEpochError  # noqa: E402
from vec.verifier import Verdict  # noqa: E402
from vec_ai.pipeline import AnalysisResult, analyze, load_anomaly_events  # noqa: E402
from vec_ai.synth import generate_stream  # noqa: E402

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
_AI_MIN_LIVE_EVENTS = 3


def _link_record(env: Env, link: Link) -> dict[str, Any]:
    """Link record plus signature status and UI role."""
    pub = env.reg.public_key(link.node_id)
    verified = pub is not None and crypto.verify(
        pub,
        crypto.canonical(link.core()),
        link.signature,
    )
    return {**link.to_record(), "verified": verified, "role": link.node_id}


def _verdict_dict(verdict: Verdict) -> dict[str, Any]:
    return {
        "ok": verdict.ok,
        "reason": verdict.reason,
        "culprit": verdict.culprit,
        "culprit_nodes": verdict.culprit_nodes,
        "evidence": verdict.evidence,
    }


def _checkpoint_record(checkpoint: Checkpoint) -> dict[str, Any]:
    return checkpoint.to_record()


def _log_state(view: LogSnapshot) -> dict[str, Any]:
    """Return current state and the latest externally verifiable checkpoint."""
    current = view.root
    checkpoint = view.latest_checkpoint
    published = checkpoint.root if checkpoint else None
    prefix_matches = (
        checkpoint is None
        or (
            checkpoint.tree_size <= view.tree_size
            and view.root_at(checkpoint.tree_size) == checkpoint.root
        )
    )
    return {
        "root": current,
        "size": view.tree_size,
        "published_root": published,
        "matches_checkpoint": prefix_matches,
        "checkpoint_covers_current": (
            checkpoint is not None
            and checkpoint.tree_size == view.tree_size
            and prefix_matches
        ),
        "checkpoint": _checkpoint_record(checkpoint) if checkpoint else None,
    }


def _env() -> Env:
    """Return this Flask application's service container."""
    return current_app.extensions["vec_env"]


def create_app(
    config: dict[str, Any] | None = None,
    *,
    env: Env | None = None,
) -> Flask:
    """Create an isolated Flask application and VEC service container."""
    application = Flask(
        __name__,
        static_folder=STATIC_DIR,
        static_url_path="/static",
    )
    application.config.from_mapping(
        DATABASE=None,
        DEMO_RESET_ENABLED=False,
    )
    if config:
        application.config.update(config)

    if env is None:
        database = application.config.get("DATABASE")
        env = (
            scenarios.bootstrap_persistent(str(database))
            if database
            else scenarios.bootstrap()
        )
    application.extensions["vec_env"] = env
    application.extensions["vec_ai_cache"] = {}
    application.extensions["vec_epoch_lock"] = threading.RLock()

    @application.errorhandler(StaleStateEpochError)
    def stale_state_epoch(_: StaleStateEpochError) -> Any:
        """Heal a worker left behind by a reset and ask the caller to retry."""
        with current_app.extensions["vec_epoch_lock"]:
            current = _env()
            if current.store is not None:
                replacement = scenarios.bootstrap_persistent(
                    str(current.store.path)
                )
                current_app.extensions["vec_env"] = replacement
                current_app.extensions["vec_ai_cache"].clear()
        return jsonify({
            "error": "state epoch changed; retry the request",
            "retryable": True,
        }), 409

    @application.get("/")
    def index() -> Any:
        return send_from_directory(STATIC_DIR, "index.html")

    @application.post("/api/scenario/<int:n>")
    def api_scenario(n: int) -> Any:
        if n not in scenarios.SCENARIO_TITLES:
            return jsonify({"error": "scenario must be 1..5"}), 404
        with current_app.extensions["vec_epoch_lock"]:
            current = _env()
            outcome = scenarios.run_scenario(current, n)
            view = current.log.snapshot()
        return jsonify({
            "scenario": n,
            "title": outcome.title,
            "payload": outcome.payload,
            "delivered": outcome.delivered,
            "chain": [_link_record(current, link) for link in outcome.links],
            "verdict": _verdict_dict(outcome.verdict),
            "log": _log_state(view),
            "log_demo": outcome.log_demo,
            "anomaly": outcome.anomaly.to_record() if outcome.anomaly else None,
        })

    @application.get("/api/log")
    def api_log() -> Any:
        with current_app.extensions["vec_epoch_lock"]:
            view = _env().log.snapshot()
        leaves = []
        for index, record in enumerate(view.iter_records()):
            is_dict = isinstance(record, dict)
            leaves.append({
                "index": index,
                "request_id": record.get("request_id", "?") if is_dict else "?",
                "reason": record.get("reason") if is_dict else None,
                "time": record.get("time") if is_dict else None,
            })
        return jsonify({**_log_state(view), "leaves": leaves})

    @application.get("/api/log/proof/<int:index>")
    def api_log_proof(index: int) -> Any:
        with current_app.extensions["vec_epoch_lock"]:
            view = _env().log.snapshot()
        if not 0 <= index < view.tree_size:
            return jsonify({"error": "index out of range"}), 404
        checkpoint = view.latest_checkpoint
        if checkpoint is None:
            return jsonify({"error": "no published checkpoint yet"}), 409
        if index >= checkpoint.tree_size:
            return jsonify({"error": "record is not checkpointed yet"}), 409
        record = view.get_record(index)
        proof = view.inclusion_proof(index, checkpoint.tree_size)
        return jsonify({
            "index": index,
            "record": record,
            "proof": proof.to_record(),
            "checkpoint": _checkpoint_record(checkpoint),
            "root": checkpoint.root,
            "current_root": view.root,
            "valid": MerkleLog.verify_inclusion(record, proof, checkpoint.root),
        })

    @application.get("/api/log/consistency/<int:old_size>/<int:new_size>")
    def api_log_consistency(old_size: int, new_size: int) -> Any:
        if old_size > new_size:
            return jsonify({"error": "old size must not exceed new size"}), 400
        with current_app.extensions["vec_epoch_lock"]:
            current = _env()
            view = current.log.snapshot()
            log_pub = current.log.public_key
            log_id = current.log.log_id
        old = view.checkpoint_at_size(old_size)
        new = view.checkpoint_at_size(new_size)
        if old is None or new is None:
            return jsonify({"error": "checkpoint size not found"}), 404
        proof = view.consistency_proof(old_size, new_size)
        valid = TransparencyLog.verify_checkpoint_transition(
            old,
            new,
            proof,
            log_pub,
            expected_log_id=log_id,
        )
        return jsonify({
            "old_checkpoint": _checkpoint_record(old),
            "new_checkpoint": _checkpoint_record(new),
            "proof": proof.to_record(),
            "valid": valid,
        })

    @application.get("/api/ai/analyze")
    def api_ai_analyze() -> Any:
        with current_app.extensions["vec_epoch_lock"]:
            view = _env().log.snapshot()
        events = load_anomaly_events(view)
        if len(events) >= _AI_MIN_LIVE_EVENTS:
            source = "live-log"
        else:
            source, events = "synthetic-demo", generate_stream()

        cache = current_app.extensions["vec_ai_cache"]
        cache_key = (source, view.root, len(events))
        if cache_key not in cache:
            result: AnalysisResult = analyze(events)
            cache[cache_key] = {
                "findings": [asdict(finding) for finding in result.findings],
                "campaigns": [asdict(campaign) for campaign in result.campaigns],
                "report": result.report,
            }
        return jsonify({
            **cache[cache_key],
            "source": source,
            "event_count": len(events),
            "advisory": True,
        })

    @application.post("/api/reset")
    def api_reset() -> Any:
        if not (
            current_app.config.get("TESTING")
            or current_app.config.get("DEMO_RESET_ENABLED")
        ):
            return jsonify({"error": "reset is disabled"}), 404
        with current_app.extensions["vec_epoch_lock"]:
            current = _env()
            if current.store is not None:
                path = str(current.store.path)
                current.store.reset_all()
                replacement = scenarios.bootstrap_persistent(path)
            else:
                replacement = scenarios.bootstrap()
            current_app.extensions["vec_env"] = replacement
            current_app.extensions["vec_ai_cache"].clear()
            view = replacement.log.snapshot()
        return jsonify({"ok": True, **_log_state(view)})

    return application


DEFAULT_DATABASE = os.path.join(PROJECT_ROOT, ".vec", "vec.sqlite3")
app = create_app({
    "DATABASE": os.environ.get("VEC_DB_PATH") or DEFAULT_DATABASE,
})


if __name__ == "__main__":
    app.config["DEMO_RESET_ENABLED"] = True
    app.run(host="127.0.0.1", port=5000, debug=False)
