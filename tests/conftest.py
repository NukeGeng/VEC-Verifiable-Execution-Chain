"""Shared pytest configuration."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _offline_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Keep the suite offline and deterministic: without this, a developer (or CI)
    with ANTHROPIC_API_KEY exported would turn every analyze()/explain() call
    into a real paid network round-trip.
    """
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
