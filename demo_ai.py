"""
demo_ai.py — CLI for the AI META-analysis layer (Day 12).

Generates an incident stream, runs the advisory pipeline, and prints the ranked
node findings (flagged nodes in RED), correlated campaigns, and the AI report.

IMPORTANT: this layer performs META-analysis on incidents the verifier has
ALREADY PROVEN cryptographically. Its output is ADVISORY (triage/prioritisation),
never evidence — the provable core alone decides "which node modified it".
"""

from __future__ import annotations

import os
import sys

from vec_ai.pipeline import analyze
from vec_ai.synth import generate_stream

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"


def main() -> None:
    if os.name == "nt":
        os.system("")
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

    bar = "=" * 74
    print(f"\n{BOLD}{CYAN}{bar}{RESET}")
    print(f"{BOLD}{CYAN}  LỚP AI — phân tích META trên sự cố ĐÃ được verifier chứng minh{RESET}")
    print(f"{DIM}  (tư vấn / triage — KHÔNG phải bằng chứng; bằng chứng là của lõi mật mã){RESET}")
    print(f"{BOLD}{CYAN}{bar}{RESET}")

    events = generate_stream()
    result = analyze(events)

    print(f"\n{BOLD}NODE FINDINGS (xếp hạng rủi ro):{RESET}")
    print(f"  {DIM}{'node':<10} {'total':>5} {'suspicion':>10} {'z':>7}  dominant{RESET}")
    for f in result.findings:
        color = RED if f.flagged else GREEN
        tag = f"  {RED}◄ FLAGGED{RESET}" if f.flagged else ""
        print(
            f"  {color}{f.node:<10}{RESET} {f.total:>5} {f.suspicion:>10.2f} "
            f"{f.z_robust:>7.2f}  {f.dominant_reason}{tag}"
        )

    print(f"\n{BOLD}CAMPAIGNS:{RESET}")
    if not result.campaigns:
        print(f"  {DIM}(none){RESET}")
    for c in result.campaigns:
        col = RED if c.severity == "high" else (YELLOW if c.severity == "medium" else DIM)
        print(
            f"  {col}[{c.severity.upper():<6}]{RESET} culprit={c.culprit} "
            f"{c.count}x {c.dominant_reason}"
        )

    print(f"\n{BOLD}BÁO CÁO AI:{RESET}")
    print(result.report)
    print()


if __name__ == "__main__":
    main()
