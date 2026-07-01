"""
synth.py — synthetic incident stream for the AI demo (Day 9).

Produces a realistic mix so the detector can PROVE it separates signal from
noise:
  * background noise: ~40 incidents spread over ~1h across 8 proxy nodes,
    random reasons in {REPLAY, FORGED, BAD_SESSION};
  * a real campaign: ~22 NODE_TAMPER incidents concentrated on "middle" over
    ~4 minutes.

These dicts mimic what pipeline.load_anomaly_events reads from the real log.
"""

from __future__ import annotations

import random
from typing import Any

BACKGROUND_NODES = [f"proxy-{i}" for i in range(8)]
BACKGROUND_REASONS = ["REPLAY", "FORGED", "BAD_SESSION"]

# Campaign lands well after the noise so its window is cleanly separated.
CAMPAIGN_START = 4000.0


def generate_stream(seed: int = 1) -> list[dict[str, Any]]:
    """Return a deterministic list of incident dicts (noise + one campaign)."""
    rng = random.Random(seed)
    events: list[dict[str, Any]] = []
    n = 0

    # --- background noise: ~40 incidents over ~1h (0..3600s) --------------- #
    # Round-robin across nodes with ~90s spacing so the SAME node's incidents are
    # ~720s apart (>> max_gap): scattered noise, never an accidental campaign.
    for i in range(40):
        node = BACKGROUND_NODES[i % len(BACKGROUND_NODES)]
        events.append({
            "request_id": f"bg-{n}",
            "reason": rng.choice(BACKGROUND_REASONS),
            "culprit": node,
            "time": i * 90.0 + rng.uniform(0.0, 20.0),
        })
        n += 1

    # --- campaign: ~22 NODE_TAMPER on "middle" within ~4 minutes ----------- #
    t = CAMPAIGN_START
    for _ in range(22):
        events.append({
            "request_id": f"atk-{n}",
            "reason": "NODE_TAMPER",
            "culprit": "middle",
            "time": t,
        })
        t += rng.uniform(4.0, 11.0)  # tight spacing -> one burst window
        n += 1

    events.sort(key=lambda e: e["time"])
    return events
