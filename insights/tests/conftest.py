"""Shared test settings."""
from __future__ import annotations

import pytest

from aif_insights import changes, github


@pytest.fixture(autouse=True)
def _no_real_registry(tmp_path, monkeypatch):
    """No test reads this machine's registry of shipped changes."""
    monkeypatch.setattr(changes, "DEFAULT_REGISTRY", tmp_path / "no-changes.toml")


@pytest.fixture(autouse=True)
def _no_github(monkeypatch):
    """No test reaches GitHub: the daily job's PR step finds nothing new unless
    a test replaces `github.build` itself."""
    empty = {"repositories": 0, "prs": 0, "linked_prs": 0, "links": 0,
             "linked_by": {"pr-link": 0, "branch": 0}, "linked_sessions": 0, "failed": []}
    monkeypatch.setattr(github, "build", lambda out, cache, **kw: empty)
