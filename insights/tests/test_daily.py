"""`aif-insights daily`: extract, review, pages; a failed step does not stop the pages."""
from __future__ import annotations

from types import SimpleNamespace

from aif_insights import cli, dashboard, derive, review, weekly


def _args(tmp_path):
    return SimpleNamespace(config=None, out=str(tmp_path), cache=str(tmp_path / "c"), workers=2, limit=7)


def test_daily_runs_every_step_and_reports_a_failed_one(tmp_path, monkeypatch, capsys):
    steps = []
    monkeypatch.setattr(cli, "load", lambda config: SimpleNamespace(open_store=lambda: "store"))

    def build(store, **kw):
        steps.append("extract")
        raise RuntimeError("R2 unreachable")
    monkeypatch.setattr(derive, "build", build)

    def judge(out, cache, *, limit, progress):
        steps.append(("review", limit))
        return {"assessed": 2, "unchanged": 5, "failed": []}
    monkeypatch.setattr(review, "review", judge)
    monkeypatch.setattr(dashboard, "write", lambda out, weeks: steps.append("dashboard") or out / "d.html")
    monkeypatch.setattr(review, "write_page", lambda out: steps.append("page") or out / "r.html")
    monkeypatch.setattr(weekly, "due", lambda out: None)

    assert cli.cmd_daily(_args(tmp_path)) == 1
    assert steps == ["extract", ("review", 7), "dashboard", "page"]
    out = capsys.readouterr().out
    assert "extract failed: RuntimeError: R2 unreachable" in out and "with failures: extract" in out


def test_daily_succeeds_when_every_step_does(tmp_path, monkeypatch):
    report = SimpleNamespace(failed=[], lines=lambda: ["sessions 3"])
    monkeypatch.setattr(cli, "load", lambda config: SimpleNamespace(open_store=lambda: "store"))
    monkeypatch.setattr(derive, "build", lambda store, **kw: report)
    monkeypatch.setattr(review, "review", lambda out, cache, **kw: {"assessed": 0, "unchanged": 3, "failed": []})
    monkeypatch.setattr(dashboard, "write", lambda out, weeks: out / "d.html")
    monkeypatch.setattr(review, "write_page", lambda out: out / "r.html")
    monkeypatch.setattr(weekly, "due", lambda out: None)
    assert cli.cmd_daily(_args(tmp_path)) == 0
    assert cli.build_parser().parse_args(["daily"]).limit == cli.DAILY_REVIEW_LIMIT
