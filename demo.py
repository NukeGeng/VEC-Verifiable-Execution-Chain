"""
demo.py — CLI demo driver (5 scenarios).

WORKFLOW: VEC_Workflow.md §9 + Design Doc §7.
Tells the VEC story on the terminal. Each scenario prints a clear narrative so
it can be narrated live to judges, colouring the tampered node/hop in RED.

Run:  python demo.py            # all scenarios
      python demo.py --scenario 2

SCENARIOS (Design Doc §7):
  1. Honest path           -> verify PASS, append to log, print Merkle root.
  2. Malicious middle (honest report) -> NODE_TAMPER @middle (input!=output).
  3. Malicious middle (lying)         -> TAMPER_HOP @middle->backend.
  4. Forged link / unknown node       -> FORGED (signature fails).
  5. Log tampering                    -> mutate a past leaf, recompute root,
                                         show it != published checkpoint root.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from typing import Any, Callable, Optional

from vec import crypto
from vec.attestation import AttestationService
from vec.chain import Envelope, Identity, Link, Node, build_chain
from vec.incident import handle_failure
from vec.log_service import TransparencyLog
from vec.merkle import MerkleLog
from vec.registry import Registry
from vec.verifier import Verdict, ReplayGuard, verify_chain

# --- ANSI colours ---------------------------------------------------------- #
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"

MEASUREMENT = "sha256:golden-runtime-v1"
PAYLOAD = {"action": "transfer", "to": "alice", "amount": 100}


def _short(h: Optional[str]) -> str:
    return h[:8] if h else "—"


# --------------------------------------------------------------------------- #
# Shared bootstrap
# --------------------------------------------------------------------------- #

@dataclass
class Env:
    ids: dict[str, Identity]
    reg: Registry
    svc: AttestationService
    svc_pub: Any
    token: Any
    verifier_priv: Any
    verifier_pub: Any
    log: TransparencyLog


def bootstrap() -> Env:
    """Phase 0 + Phase 1: keys, registry, attestation session, verifier, log."""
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
    log = TransparencyLog(log_priv)

    return Env(ids, reg, svc, svc.public_key, token, verifier_priv, verifier_pub, log)


def _make_chain(
    env: Env,
    *,
    transform: Optional[Callable[[Any], Any]] = None,
    honest_report: bool = True,
    session_id: Optional[str] = None,
):
    client = Node(env.ids["client"], is_forwarder=False)
    middle = Node(
        env.ids["middle"], transform=transform, honest_report=honest_report,
        is_forwarder=True,
    )
    backend = Node(env.ids["backend"], is_forwarder=False)
    return build_chain(
        client, [middle, backend], PAYLOAD,
        session_id=session_id or env.token.session_id,
    )


# --------------------------------------------------------------------------- #
# Pretty printing
# --------------------------------------------------------------------------- #

def _header(n: int, title: str) -> None:
    bar = "=" * 70
    print(f"\n{BOLD}{CYAN}{bar}{RESET}")
    print(f"{BOLD}{CYAN}  KỊCH BẢN {n} — {title}{RESET}")
    print(f"{BOLD}{CYAN}{bar}{RESET}")


def _print_chain(links: list[Link], reg: Registry, verdict: Verdict) -> None:
    print(f"\n{BOLD}Chuỗi bằng chứng  client → middle → backend:{RESET}")
    culprit = verdict.culprit or ""
    for link in links:
        pub = reg.public_key(link.node_id)
        sig_ok = pub is not None and crypto.verify(
            pub, crypto.canonical(link.core()), link.signature
        )
        bad = (not verdict.ok) and link.node_id in culprit
        color = RED if bad else GREEN
        sig = f"{GREEN}✔{RESET}" if sig_ok else f"{RED}✘{RESET}"
        mark = f"   {RED}◄── {verdict.reason}{RESET}" if bad else ""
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


def _run_incident(env: Env, verdict: Verdict) -> None:
    """Record the signed anomaly event and show it landed in the log."""
    event = handle_failure(
        verdict, env.verifier_priv, env.log,
        alert=lambda msg: print(f"  {YELLOW}⚠ ALERT {msg}{RESET}"),
    )
    ok = crypto.verify(
        env.verifier_pub, crypto.canonical(event.core()), event.signature
    )
    print(
        f"  {DIM}AnomalyEvent đã ký (sig={_short(event.signature)}, "
        f"verify={ok}) → ghi vào transparency log.{RESET}"
    )


def _log_envelope(env: Env, result) -> None:
    record = Envelope(
        result.request_id, result.session_id, result.delivered_payload, result.links
    ).to_record()
    env.log.append_record(record)
    cp = env.log.checkpoint()
    print(
        f"  {DIM}Log: size={cp.tree_size} root={_short(cp.root)} "
        f"(checkpoint đã ký).{RESET}"
    )


# --------------------------------------------------------------------------- #
# Scenarios
# --------------------------------------------------------------------------- #

def run_scenario_1_honest() -> None:
    _header(1, "Đường trung thực (honest path)")
    env = bootstrap()
    result = _make_chain(env)
    verdict = verify_chain(
        result.request_id, result.links, result.forwarder_ids,
        env.reg, env.token, env.svc_pub, ReplayGuard(),
    )
    _print_chain(result.links, env.reg, verdict)
    _print_verdict(verdict)
    _log_envelope(env, result)


def run_scenario_2_node_tamper() -> None:
    _header(2, "Middle sửa payload + ký TRUNG THỰC → NODE_TAMPER")
    env = bootstrap()
    result = _make_chain(env, transform=lambda p: {**p, "amount": 999_999})
    verdict = verify_chain(
        result.request_id, result.links, result.forwarder_ids,
        env.reg, env.token, env.svc_pub, ReplayGuard(),
    )
    _print_chain(result.links, env.reg, verdict)
    _print_verdict(verdict)
    _run_incident(env, verdict)


def run_scenario_3_lying_hop() -> None:
    _header(3, "Middle sửa payload + NÓI DỐI → TAMPER_HOP")
    env = bootstrap()
    result = _make_chain(
        env, transform=lambda p: {**p, "amount": 999_999}, honest_report=False
    )
    verdict = verify_chain(
        result.request_id, result.links, result.forwarder_ids,
        env.reg, env.token, env.svc_pub, ReplayGuard(),
    )
    _print_chain(result.links, env.reg, verdict)
    _print_verdict(verdict)
    _run_incident(env, verdict)


def run_scenario_4_forged() -> None:
    _header(4, "Link ký bằng khóa LẠ (không trong registry) → FORGED")
    env = bootstrap()
    result = _make_chain(env)

    evil = Identity.create("evil")  # never registered
    orig = result.links[1]
    bad = Link(
        node_id="evil",
        prev_link_hash=orig.prev_link_hash,
        input_hash=orig.input_hash,
        output_hash=orig.output_hash,
        session_id=orig.session_id,
        counter=orig.counter,
        nonce=orig.nonce,
        timestamp=orig.timestamp,
    )
    bad.signature = crypto.sign(evil.private_key, crypto.canonical(bad.core()))
    result.links[1] = bad

    verdict = verify_chain(
        result.request_id, result.links, result.forwarder_ids,
        env.reg, env.token, env.svc_pub, ReplayGuard(),
    )
    _print_chain(result.links, env.reg, verdict)
    _print_verdict(verdict)
    _run_incident(env, verdict)


def run_scenario_5_log_tamper() -> None:
    _header(5, "Kẻ vận hành sửa LOG cũ → root đổi ≠ checkpoint (LOG_TAMPER)")
    env = bootstrap()
    result = _make_chain(env)
    record = Envelope(
        result.request_id, result.session_id, result.delivered_payload, result.links
    ).to_record()
    index, _ = env.log.append_record(record)
    env.log.append_record({"request_id": "r2", "note": "another request"})

    cp = env.log.checkpoint()  # published, signed root over the full tree
    proof = env.log.tree.inclusion_proof(index)  # proof against the published root
    print(f"\n  {DIM}Root đã công bố (checkpoint đã ký): {_short(cp.root)}{RESET}")
    print(
        f"  {GREEN}Inclusion proof cho leaf {index}: "
        f"{MerkleLog.verify_inclusion(record, proof, cp.root)}{RESET}"
    )

    # Malicious operator rewrites a past leaf.
    env.log.tree.tamper_record(index, {**record, "chain": ["TAMPERED"]})
    new_root = env.log.current_root()
    print(f"  {RED}Sau khi sửa leaf {index} → root mới: {_short(new_root)}{RESET}")
    print(
        f"  {BOLD}{RED}root mới ≠ root checkpoint: {new_root != cp.root}  "
        f"→ LOG BỊ XÂM PHẠM (tamper-evident).{RESET}"
    )

    verdict = Verdict(
        request_id=result.request_id, ok=False, reason="LOG_TAMPER",
        culprit="log-operator",
        evidence=[{"published_root": cp.root, "recomputed_root": new_root}],
    )
    _print_verdict(verdict)
    _run_incident(env, verdict)


SCENARIOS = {
    1: run_scenario_1_honest,
    2: run_scenario_2_node_tamper,
    3: run_scenario_3_lying_hop,
    4: run_scenario_4_forged,
    5: run_scenario_5_log_tamper,
}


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
        SCENARIOS[args.scenario]()
    else:
        for n in sorted(SCENARIOS):
            SCENARIOS[n]()
    print()


if __name__ == "__main__":
    main()
