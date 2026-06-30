"""
VEC — Verifiable Execution Chain.

Core (implemented):   crypto, chain, merkle
To implement (specs): registry, attestation, log_service, verifier, incident
See TASKS.md for the ordered build plan and VEC_Workflow.md for the spec.
"""

from . import crypto, chain, merkle  # noqa: F401

__version__ = "0.1.0"
