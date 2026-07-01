"""
vec_ai — META-analysis layer ON TOP of the provable core.

BOUNDARY (one-way): data flows provable-core -> AI only. This package only READS
AnomalyEvents that verifier.py has ALREADY proven cryptographically. It never
creates or edits a Verdict/AnomalyEvent, and `vec/` must never import `vec_ai`.

AI output is advisory (triage/prioritisation), NEVER evidence.
"""

__version__ = "0.1.0"
