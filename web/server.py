"""
server.py — Flask visualizer for VEC (chain strip + Merkle log).

Reuses vec.* — no crypto/verification logic is re-implemented here. Runs the 5
demo scenarios and returns JSON so the frontend can draw the chain and log and
colour the tampered node/hop RED.

Run:  python web/server.py   ->  http://127.0.0.1:5000   (offline, localhost only)
"""

from __future__ import annotations

import os
import sys
from dataclasses import asdict, dataclass
from typing import Any, Callable, Optional

from flask import Flask, jsonify, send_from_directory

# Make the project root importable when run as `python web/server.py`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vec import crypto  # noqa: E402
from vec.attestation import AttestationService  # noqa: E402
from vec.chain import Envelope, Identity, Link, Node, build_chain  # noqa: E402
from vec.incident import handle_failure  # noqa: E402
from vec.log_service import TransparencyLog  # noqa: E402
from vec.merkle import MerkleLog  # noqa: E402
from vec.registry import Registry  # noqa: E402
from vec.verifier import ReplayGuard, Verdict, verify_chain  # noqa: E402

from vec_ai.pipeline import analyze  # noqa: E402
from vec_ai.synth import generate_stream  # noqa: E402

MEASUREMENT = "sha256:golden-runtime-v1"
PAYLOAD = {"action": "transfer", "to": "alice", "amount": 100}

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
app = Flask(__name__, static_folder=STATIC_DIR, static_url_path="")


# --------------------------------------------------------------------------- #
# Shared, persistent environment (so the Merkle log accumulates across clicks)
# --------------------------------------------------------------------------- #

@dataclass
class Env:
    ids: dict[str, Identity]
    reg: Registry
    svc_pub: Any
    token: Any
    verifier_priv: Any
    verifier_pub: Any
    log: TransparencyLog


def _bootstrap() -> Env:
    reg = Registry()
    ids = {name: Identity.create(name) for name in ("client", "middle", "backend")}
    for identity in ids.values():
        reg.register(identity)

    svc_priv, _ = crypto.generate_keypair()
    svc = AttestationService(svc_priv)
    reg.register_public("attestation-service", svc.public_key)
    token = svc.attest("client", measurement=MEASUREMENT)

    verifier_priv, verifier_pub = crypto.generate_keypair()
    log_priv, _ = crypto.generate_keypair()
    return Env(ids, reg, svc.public_key, token, verifier_priv, verifier_pub,
               TransparencyLog(log_priv))


ENV = _bootstrap()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _make_chain(
    *,
    transform: Optional[Callable[[Any], Any]] = None,
    honest_report: bool = True,
):
    client = Node(ENV.ids["client"], is_forwarder=False)
    middle = Node(
        ENV.ids["middle"], transform=transform, honest_report=honest_report,
        is_forwarder=True,
    )
    backend = Node(ENV.ids["backend"], is_forwarder=False)
    return build_chain(client, [middle, backend], PAYLOAD,
                       session_id=ENV.token.session_id)


def _link_record(link: Link) -> dict[str, Any]:
    pub = ENV.reg.public_key(link.node_id)
    verified = pub is not None and crypto.verify(
        pub, crypto.canonical(link.core()), link.signature
    )
    rec = link.to_record()
    rec["verified"] = verified
    rec["role"] = link.node_id
    return rec


def _verdict_dict(v: Verdict) -> dict[str, Any]:
    return {"ok": v.ok, "reason": v.reason, "culprit": v.culprit,
            "evidence": v.evidence}


def _verify(result) -> Verdict:
    return verify_chain(
        result.request_id, result.links, result.forwarder_ids,
        ENV.reg, ENV.token, ENV.svc_pub, ReplayGuard(),
    )


def _log_state() -> dict[str, Any]:
    return {"root": ENV.log.current_root(), "size": len(ENV.log.tree)}


def _finish(result, verdict: Verdict, delivered: Any) -> dict[str, Any]:
    """Append envelope (honest) or record the signed anomaly (fail); build reply."""
    anomaly = None
    if verdict.ok:
        record = Envelope(result.request_id, result.session_id, delivered,
                          result.links).to_record()
        ENV.log.append_record(record)
    else:
        event = handle_failure(verdict, ENV.verifier_priv, ENV.log)
        anomaly = event.to_record()

    return {
        "payload": PAYLOAD,
        "delivered": delivered,
        "chain": [_link_record(link) for link in result.links],
        "verdict": _verdict_dict(verdict),
        "log": _log_state(),
        "anomaly": anomaly,
    }


# --------------------------------------------------------------------------- #
# Scenarios
# --------------------------------------------------------------------------- #

def _scenario_1():
    result = _make_chain()
    return _finish(result, _verify(result), result.delivered_payload)


def _scenario_2():
    result = _make_chain(transform=lambda p: {**p, "amount": 999_999})
    return _finish(result, _verify(result), result.delivered_payload)


def _scenario_3():
    result = _make_chain(transform=lambda p: {**p, "amount": 999_999},
                         honest_report=False)
    return _finish(result, _verify(result), result.delivered_payload)


def _scenario_4():
    result = _make_chain()
    evil = Identity.create("evil")
    orig = result.links[1]
    bad = Link(
        node_id="evil", prev_link_hash=orig.prev_link_hash,
        input_hash=orig.input_hash, output_hash=orig.output_hash,
        session_id=orig.session_id, counter=orig.counter, nonce=orig.nonce,
        timestamp=orig.timestamp,
    )
    bad.signature = crypto.sign(evil.private_key, crypto.canonical(bad.core()))
    result.links[1] = bad
    return _finish(result, _verify(result), result.delivered_payload)


def _scenario_5():
    result = _make_chain()
    record = Envelope(result.request_id, result.session_id,
                      result.delivered_payload, result.links).to_record()
    index, _ = ENV.log.append_record(record)
    cp = ENV.log.checkpoint()          # published, signed root
    published_root = cp.root

    ENV.log.tree.tamper_record(index, {**record, "chain": ["TAMPERED"]})
    new_root = ENV.log.current_root()

    verdict = Verdict(
        request_id=result.request_id, ok=False, reason="LOG_TAMPER",
        culprit="log-operator",
        evidence=[{"published_root": published_root, "recomputed_root": new_root}],
    )
    event = handle_failure(verdict, ENV.verifier_priv, ENV.log)
    return {
        "payload": PAYLOAD,
        "delivered": result.delivered_payload,
        "chain": [_link_record(link) for link in result.links],
        "verdict": _verdict_dict(verdict),
        "log": {**_log_state(), "published_root": published_root,
                "tampered": new_root != published_root},
        "anomaly": event.to_record(),
    }


SCENARIOS = {1: _scenario_1, 2: _scenario_2, 3: _scenario_3,
             4: _scenario_4, 5: _scenario_5}


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #

@app.route("/")
def index():
    return send_from_directory(STATIC_DIR, "index.html")


@app.route("/api/scenario/<int:n>")
def api_scenario(n: int):
    if n not in SCENARIOS:
        return jsonify({"error": "scenario must be 1..5"}), 404
    return jsonify({"scenario": n, **SCENARIOS[n]()})


@app.route("/api/log")
def api_log():
    tree = ENV.log.tree
    leaves = []
    for i in range(len(tree)):
        rec = tree.get_record(i)
        leaves.append({
            "index": i,
            "request_id": rec.get("request_id", "?") if isinstance(rec, dict) else "?",
            "reason": rec.get("reason") if isinstance(rec, dict) else None,
            "time": rec.get("time") if isinstance(rec, dict) else None,
        })
    return jsonify({"root": ENV.log.current_root(), "size": len(tree),
                    "leaves": leaves})


@app.route("/api/log/proof/<int:index>")
def api_log_proof(index: int):
    tree = ENV.log.tree
    if not (0 <= index < len(tree)):
        return jsonify({"error": "index out of range"}), 404
    record = tree.get_record(index)
    proof = tree.inclusion_proof(index)
    root = ENV.log.current_root()
    return jsonify({
        "index": index, "proof": proof, "root": root,
        "valid": MerkleLog.verify_inclusion(record, proof, root),
    })


@app.route("/api/ai/analyze")
def api_ai_analyze():
    """
    AI META-analysis panel (advisory, NOT evidence). Runs the one-way pipeline
    over a rich incident stream: detector + campaigns + explainer.
    """
    result = analyze(generate_stream())
    return jsonify({
        "findings": [asdict(f) for f in result.findings],
        "campaigns": [asdict(c) for c in result.campaigns],
        "report": result.report,
        "advisory": True,
    })


@app.route("/api/reset")
def api_reset():
    """Rebuild the environment (fresh log) — handy for a clean demo run."""
    global ENV
    ENV = _bootstrap()
    return jsonify({"ok": True, **_log_state()})


if __name__ == "__main__":
    # Bind to localhost only — never 0.0.0.0 (offline demo, no LAN exposure).
    app.run(host="127.0.0.1", port=5000, debug=False)
