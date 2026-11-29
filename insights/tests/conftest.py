"""Shared test settings."""
from __future__ import annotations

import pytest

from aif_insights import changes


@pytest.fixture(autouse=True)
def _no_real_registry(tmp_path, monkeypatch):
    """No test reads this machine's registry of shipped changes."""
    monkeypatch.setattr(changes, "DEFAULT_REGISTRY", tmp_path / "no-changes.toml")
