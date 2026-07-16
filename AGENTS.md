# AGENTS.md — VEC contributor guide

This file applies to the whole repository. It complements `CLAUDE.md`; when a
more deeply nested `AGENTS.md` exists, the nested file governs that subtree.

## Project purpose and scope

VEC (Verifiable Execution Chain) is a Python 3.11+ security prototype. For each
request flowing through `client -> middle -> backend`, nodes emit signed links
that let a verifier detect and localize payload modification. Completed requests
and signed incidents are anchored in a Merkle transparency log.

The provable core is authoritative. AI output is advisory only and must never be
used to create, modify, or override a cryptographic verdict.

Current scope:

- Ed25519-signed execution links and canonical SHA-256 commitments.
- Trusted route and forwarder policy enforcement.
- Session-bound, simulated attestation (no real SGX/SEV hardware).
- Replay protection, incident recording, Merkle proofs, and checkpoints.
- CLI and localhost Flask demonstrations.
- Read-only AI incident triage with an offline fallback.

Out of scope unless the user explicitly changes it: zkVM/execution proofs,
side-channel resistance, DoS resistance, and production TEE integration.

Some design/workflow documents referenced by `CLAUDE.md` may be stored on
another machine and absent from this checkout. Do not invent their contents or
block safe work solely because they are missing. Use the current code, tests,
`README.md`, `CLAUDE.md`, and explicit user direction; reconcile the external
documents when they are restored.

## Repository map

- `vec/`: cryptographically provable core.
- `vec_ai/`: advisory analytics that may read core records but not judge them.
- `scenarios.py`: shared application/orchestration layer for all demo surfaces.
- `demo.py`: core CLI renderer.
- `demo_ai.py`: advisory AI CLI renderer.
- `web/`: localhost Flask API and vanilla HTML/CSS/JS UI.
- `tests/`: executable security and acceptance specifications.

Keep scenario behavior in `scenarios.py`; CLI and web code should render or
serialize its structured results instead of reimplementing verification logic.

## Security invariants

Treat these as requirements, not style preferences:

1. Use asymmetric Ed25519 signatures. Do not replace node signatures with HMAC.
2. Route all hashing, signing, verification, key generation, and canonical JSON
   serialization through `vec/crypto.py`.
3. Serialize every signed structure with `crypto.canonical(...)`.
4. A link signature authenticates its complete `core()`; changing a signed field
   must invalidate the signature.
5. Verification policy is trusted configuration. Never derive expected topology
   or forwarder permissions from an incoming envelope or chain.
6. Verification must reject empty, truncated, reordered, duplicated, or extended
   routes before returning PASS.
7. Forwarders must satisfy `input_hash == output_hash`; an allowed transformer
   needs an explicit trusted policy rule.
8. Attestation must bind the session, node identity, expected measurement, and
   the signing-key fingerprint used by that node.
9. Replay checks and log appends must be atomic when backed by persistent state.
10. Transparency-log records must be immutable snapshots. Do not retain or
    return mutable references that can silently diverge from their leaf hashes.
11. A signed checkpoint authenticates a snapshot; append-only history additionally
    requires monotonic tree sizes and a valid consistency proof.
12. Signed anomaly events are evidence produced by the verifier. AI code may only
    read verified events and must label all output as advisory.

The core package `vec/` must never import `vec_ai`. AI modules must not import
verdict or anomaly producers to make security decisions.

## Coding conventions

- Target Python 3.11+ and add type hints to new or changed public APIs.
- Add concise docstrings to public classes, functions, and methods.
- Prefer frozen dataclasses, tuples, and `frozenset` for trusted configuration.
- Validate inputs at trust boundaries and fail closed on malformed security data.
- Keep pure cryptographic/data transformations separate from storage and Flask.
- Avoid global mutable security state. Inject services/configuration into callers.
- Keep localhost demo defaults (`127.0.0.1`, debug disabled).
- State-changing HTTP endpoints use POST; test/demo reset endpoints must not be
  enabled accidentally in a production configuration.
- Do not commit private keys, API keys, `.pem`, `.key`, databases, or local logs.
- Do not add a dependency unless the standard library or an existing dependency
  cannot reasonably solve the problem.

## Tests and verification

Install all current dependency groups before running the full suite:

```bash
python3 -m pip install -r requirements.txt -r requirements-ai.txt
```

Primary checks:

```bash
python3 -m pytest -q
python3 demo.py --scenario 1
env -u ANTHROPIC_API_KEY python3 demo_ai.py
python3 -c "import web.server"
```

Tests must not call a paid/network LLM. Clear `ANTHROPIC_API_KEY` and exercise the
deterministic offline fallback. Add a regression test for every security bug.

For verifier changes, cover both honest traffic and the relevant attack, and
assert `ok`, `reason`, `culprit`, and `culprit_nodes`. Important negative cases
include invalid signatures, wrong sessions, route truncation/reordering, policy
bypass, replay after restart, mutable-log records, invalid inclusion/consistency
proofs, and mixed-node attestation bundles.

For storage changes, test restart recovery, uniqueness constraints, transaction
rollback, and simultaneous replay attempts. For API changes, test status codes,
HTTP methods, and response schemas with Flask's test client.

## Git workflow

- Preserve unrelated user changes and inspect `git status` before editing.
- Use focused branches and Conventional Commit messages.
- Keep one security concern per commit when practical.
- Do not rewrite history, delete branches, push, or open a pull request unless
  the user explicitly asks.
- Before handoff, run the most complete available test suite and report any check
  that could not be executed.

## Definition of done

A change is complete when:

- Its security invariant is enforced by trusted code, not caller convention.
- Honest behavior still passes and at least one attack regression is covered.
- CLI and web use the same scenario behavior.
- Provable-core and advisory-AI dependency direction remains one-way.
- Tests and smoke checks pass in a fresh environment.
- No secret, generated database, cache, or unrelated change is included.
