"""
demo.py — CLI demo driver (5 scenarios).

WORKFLOW: VEC_Workflow.md §9 + Design Doc §7.
The scenario logic lives in scenarios.py (shared with web/server.py so the CLI
and the web UI always tell the same story); this file only renders ANSI.

Run:  python demo.py            # all scenarios
      python demo.py --scenario 2
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Optional

import scenarios
from scenarios import Env, ScenarioOutcome, bootstrap, run_scenario
from vec import crypto
from vec.chain import Link
from vec.verifier import CHAIN_BROKEN, TAMPER_HOP, Verdict

# --- ANSI colours ---------------------------------------------------------- #
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"

# Hop reasons implicate BOTH end nodes (investigate both ends, workflow §8.1);
# render them distinctly from single-node culprits.
HOP_REASONS = {TAMPER_HOP, CHAIN_BROKEN}


def _short(h: Optional[str]) -> str:
    return h[:8] if h else "—"


def _header(n: int, title: str) -> None:
    bar = "=" * 70
    print(f"\n{BOLD}{CYAN}{bar}{RESET}")
    print(f"{BOLD}{CYAN}  KỊCH BẢN {n} — {title}{RESET}")
    print(f"{BOLD}{CYAN}{bar}{RESET}")


def _print_chain(env: Env, links: list[Link], verdict: Verdict) -> None:
    print(f"\n{BOLD}Chuỗi bằng chứng  client → middle → backend:{RESET}")
    is_hop = verdict.reason in HOP_REASONS
    for link in links:
        pub = env.reg.public_key(link.node_id)
        sig_ok = pub is not None and crypto.verify(
            pub, crypto.canonical(link.core()), link.signature
        )
        implicated = (not verdict.ok) and link.node_id in verdict.culprit_nodes
        color = (YELLOW if is_hop else RED) if implicated else GREEN
        sig = f"{GREEN}✔{RESET}" if sig_ok else f"{RED}✘{RESET}"
        if implicated:
            label = f"hop {verdict.reason}" if is_hop else verdict.reason
            mark = f"   {color}◄── {label}{RESET}"
        else:
            mark = ""
        print(
            f"  {color}[{link.node_id:<8}]{RESET} counter={link.counter} "
            f"in={_short(link.input_hash)} → out={_short(link.output_hash)} "
            f"sig={sig}{mark}"
        )


def _print_verdict(verdict: Verdict) -> None:
    if verdict.ok:
        print(f"\n{BOLD}{GREEN}VERDICT: PASS ✔  — không phát hiện sửa đổi.{RESET}")
    else:
        print(
            f"\n{BOLD}{RED}VERDICT: FAIL ✘  reason={verdict.reason}  "
            f"culprit={verdict.culprit}{RESET}"
        )


def _print_outcome(env: Env, outcome: ScenarioOutcome) -> None:
    _print_chain(env, outcome.links, outcome.verdict)

    if outcome.log_demo:
        d = outcome.log_demo
        print(
            f"\n  {DIM}Root đã công bố (checkpoint đã ký): "
            f"{_short(d['published_root'])}{RESET}"
        )
        print(
            f"  {GREEN}Inclusion proof cho leaf {d['index']}: "
            f"{d['proof_valid_before']}{RESET}"
        )
        print(
            f"  {RED}Sau khi sửa leaf {d['index']} → root mới: "
            f"{_short(d['recomputed_root'])}{RESET}"
        )
        print(
            f"  {BOLD}{RED}root mới ≠ root checkpoint: {d['tampered']}  "
            f"→ LOG BỊ XÂM PHẠM (tamper-evident).{RESET}"
        )

    _print_verdict(outcome.verdict)

    if outcome.anomaly:
        event = outcome.anomaly
        ok = crypto.verify(
            env.verifier_pub, crypto.canonical(event.core()), event.signature
        )
        print(
            f"  {DIM}AnomalyEvent đã ký (sig={_short(event.signature)}, "
            f"verify={ok}) → ghi vào transparency log.{RESET}"
        )
    elif outcome.verdict.ok:
        cp = env.checkpoint
        print(
            f"  {DIM}Log: size={cp.tree_size} root={_short(cp.root)} "
            f"(checkpoint đã ký).{RESET}"
        )


def _run(n: int) -> None:
    env = bootstrap()  # fresh, isolated environment per scenario (CLI story)
    _header(n, scenarios.SCENARIO_TITLES[n])
    outcome = run_scenario(
        env, n, alert=lambda msg: print(f"  {YELLOW}⚠ ALERT {msg}{RESET}")
    )
    _print_outcome(env, outcome)


def main() -> None:
    if os.name == "nt":
        os.system("")  # enable ANSI escape processing on Windows 10+
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # print Vietnamese/box chars
    except (AttributeError, ValueError):
        pass

    parser = argparse.ArgumentParser(description="VEC demo")
    parser.add_argument("--scenario", type=int, choices=range(1, 6))
    args = parser.parse_args()

    if args.scenario:
        _run(args.scenario)
    else:
        for n in sorted(scenarios.SCENARIO_TITLES):
            _run(n)
    print()


if __name__ == "__main__":
    main()
