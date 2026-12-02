"""Shared test settings."""
from __future__ import annotations

import pytest

from aif_insights import changes, github, grafana, reconcile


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


@pytest.fixture(autouse=True)
def _no_grafana(monkeypatch):
    """No test reads this machine's Grafana credentials or reaches Grafana:
    the daily job skips the reconciliation unless a test provides them."""
    monkeypatch.setattr(reconcile, "credentials", lambda *a, **k: None)


@pytest.fixture(autouse=True)
def _no_otlp(monkeypatch):
    """No test sends metrics: the daily job skips the Grafana step unless a test
    provides credentials."""
    monkeypatch.setattr(grafana, "credentials", lambda *a, **k: None)
