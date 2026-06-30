"""
demo.py — CLI demo driver (5 scenarios).

WORKFLOW: VEC_Workflow.md §9 + Design Doc §7.
Tells the VEC story on the terminal. Each scenario prints a clear narrative so
it can be narrated live to judges. Use colors/box-drawing for readability.

Run:  python demo.py            # all scenarios
      python demo.py --scenario 2

>>> IMPLEMENT run_scenario_* using the now-complete vec.* modules. <<<

SCENARIOS (must match Design Doc §7):
  1. Honest path           -> verify PASS, append to log, print Merkle root.
  2. Malicious middle (honest report) -> NODE_TAMPER @middle (input!=output).
  3. Malicious middle (lying)         -> TAMPER_HOP @middle->backend (continuity break).
  4. Forged link / unknown node       -> FORGED (signature fails).
  5. Log tampering                    -> mutate a past leaf, recompute root,
                                         show it != published checkpoint root;
                                         plus a valid inclusion proof.

For every FAIL scenario also call incident.handle_failure(...) and show that a
signed AnomalyEvent was appended to the log.

IMPLEMENTATION SKETCH (bootstrap shared by all scenarios):
  - create Identities: client, middle, backend, attestation_service, log
  - registry.register(...) for each node + register_public for the service key
  - token = attestation_service.attest("client", measurement="…")   # session
  - build_chain(client, [middle, backend], payload, session_id=token.session_id)
  - verifier.verify_chain(...) -> Verdict ; print verdict nicely
"""

from __future__ import annotations

import argparse


def run_scenario_1_honest() -> None:
    raise NotImplementedError


def run_scenario_2_node_tamper() -> None:
    raise NotImplementedError


def run_scenario_3_lying_hop() -> None:
    raise NotImplementedError


def run_scenario_4_forged() -> None:
    raise NotImplementedError


def run_scenario_5_log_tamper() -> None:
    raise NotImplementedError


def main() -> None:
    parser = argparse.ArgumentParser(description="VEC demo")
    parser.add_argument("--scenario", type=int, choices=range(1, 6))
    args = parser.parse_args()
    # TODO: dispatch to the requested scenario, or run all in order.
    raise NotImplementedError


if __name__ == "__main__":
    main()
