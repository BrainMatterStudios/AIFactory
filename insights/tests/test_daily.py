"""`aif-insights daily`: extract, PRs, review, pages; a failed step does not stop the pages."""
from __future__ import annotations

from types import SimpleNamespace

from aif_insights import cli, dashboard, derive, github, review, weekly


def _args(tmp_path):
    return SimpleNamespace(config=None, out=str(tmp_path), cache=str(tmp_path / "c"), workers=2, limit=7)


def test_daily_runs_every_step_and_reports_a_failed_one(tmp_path, monkeypatch, capsys):
    steps = []
    monkeypatch.setattr(cli, "load", lambda config: SimpleNamespace(open_store=lambda: "store"))

    def build(store, **kw):
        steps.append("extract")
        raise RuntimeError("R2 unreachable")
    monkeypatch.setattr(derive, "build", build)

    def prs(out, cache, **kw):
        steps.append("github")
        raise RuntimeError("no GitHub token")
    monkeypatch.setattr(github, "build", prs)

    def judge(out, cache, *, limit, progress):
        steps.append(("review", limit))
        return {"assessed": 2, "unchanged": 5, "failed": []}
    monkeypatch.setattr(review, "review", judge)
    monkeypatch.setattr(dashboard, "write", lambda out, weeks: steps.append("dashboard") or out / "d.html")
    monkeypatch.setattr(review, "write_page", lambda out: steps.append("page") or out / "r.html")
    monkeypatch.setattr(weekly, "due", lambda out: None)

    assert cli.cmd_daily(_args(tmp_path)) == 1
    assert steps == ["extract", "github", ("review", 7), "dashboard", "page"]
    out = capsys.readouterr().out
    assert "extract failed: RuntimeError: R2 unreachable" in out and "github failed: RuntimeError" in out
    assert "with failures: extract, github" in out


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


def test_daily_fetches_the_prs_after_extract_and_before_the_weekly_report(tmp_path, monkeypatch, capsys):
    steps = []
    report = SimpleNamespace(failed=[], lines=lambda: [])
    monkeypatch.setattr(cli, "load", lambda config: SimpleNamespace(open_store=lambda: "store"))
    monkeypatch.setattr(derive, "build", lambda store, **kw: steps.append("extract") or report)

    def prs(out, cache, **kw):
        steps.append("github")
        return {"repositories": 2, "prs": 40, "linked_prs": 30, "links": 31,
                "linked_by": {"pr-link": 29, "branch": 2}, "linked_sessions": 5, "failed": ["o/x: rate limited"]}
    monkeypatch.setattr(github, "build", prs)
    monkeypatch.setattr(review, "review", lambda out, cache, **kw: steps.append("review")
                        or {"assessed": 0, "unchanged": 0, "failed": []})
    monkeypatch.setattr(weekly, "due", lambda out: steps.append("weekly") and None)
    monkeypatch.setattr(dashboard, "write", lambda out, weeks: out / "d.html")
    monkeypatch.setattr(review, "write_page", lambda out: out / "r.html")
    assert cli.cmd_daily(_args(tmp_path)) == 1
    assert steps == ["extract", "github", "review", "weekly"]
    out = capsys.readouterr().out
    assert "repositories 2: 40 PRs, 30 linked to sessions" in out and "failed: o/x: rate limited" in out
    assert "with failures: github" in out
