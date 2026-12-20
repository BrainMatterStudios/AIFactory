"""Phase A2: the KPIs sent to Grafana Cloud and the dashboard that reads them. No network."""
from __future__ import annotations

import io
import json
import urllib.error
from datetime import date
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_changes import world  # noqa: F401  (the fixture: sessions, PRs, links and reviews)

from aif_insights import cli, dashboard, derive, grafana, review, weekly

TODAY = date(2026, 11, 23)          # window 2026-11-16 .. 2026-11-22
#: Taken at import, before the autouse fixture replaces it for every test.
_REAL_CREDENTIALS = grafana.credentials


def _by(points, kpi, **labels):
    want = {"agent": "all", "mode": "all", "repo": "all", "env": "all", **labels}
    [p] = [p for p in points if p.kpi == kpi and p.labels() == {"kpi": kpi, **want}]
    return p


def test_the_snapshot_uses_the_kpi_formulas_over_the_last_seven_days(world):  # noqa: F811
    out, records = world
    points = grafana.snapshot(out, TODAY, records=records)
    # PRs 10-14 in o/h, 4 of 5 green first time; the older PRs are outside the window
    assert (_by(points, "first_pass_ci").value, _by(points, "first_pass_ci").samples) == (0.8, 5)
    assert _by(points, "first_pass_ci", repo="o/h").samples == 5
    assert _by(points, "first_pass_ci", agent="claude-code", repo="o/h").value == 0.8
    # one session in the window ("a"): no corrections; per week, its cost
    assert _by(points, "correction_loops", agent="claude-code", mode="interactive").value == 0.0
    assert _by(points, "cost_usd").value == 1.0
    assert (_by(points, "completed_rate").value, _by(points, "smooth_rate").value) == (1.0, 1.0)
    # nothing about a person or a session leaves
    assert {k for p in points for k in p.labels()} == set(grafana.LABELS)
    assert not {p.agent for p in points} - {"all", "claude-code"}


def test_deploys_and_the_archive_share_are_included(tmp_path, world):  # noqa: F811
    out, records = world
    import duckdb

    rows = [{"env": "prod", "at": "2026-11-20T10:00:00Z", "status": "done", "source": "dokploy",
             "failed_change": i == 0, "recovery_h": 2.0 if i == 0 else None} for i in range(4)]
    rows.append({"env": "prod", "at": "2026-11-20T11:00:00Z", "status": "done", "source": "estimate",
                 "failed_change": False, "recovery_h": None})
    src = tmp_path / "d.jsonl"
    src.write_text("\n".join(json.dumps(r) for r in rows))
    duckdb.sql(f"COPY (SELECT * FROM read_json_auto('{src}')) TO '{out / 'deploys.parquet'}' (FORMAT parquet)")
    (out / "reconcile.json").write_text(json.dumps({"2026-11-22": {
        "day": "2026-11-22", "seen": 10, "in_progress": 1, "archived": 9, "missing": [], "share": 1.0}}))
    points = grafana.snapshot(out, TODAY, records=records)
    assert (_by(points, "deploys", env="prod").value, _by(points, "change_fail_rate", env="prod").value) == (4, 0.25)
    assert _by(points, "recovery_h", env="prod").samples == 1          # estimates are not counted
    assert (_by(points, "archived_share", agent="claude-code").value,
            _by(points, "archived_share", agent="claude-code").samples) == (1.0, 9)


def test_the_payload_is_two_unitless_gauges():
    points = [grafana.Point("first_pass_ci", 0.75, 8, repo="o/h")]
    body = grafana.payload(points, at=1_700_000_000)
    metrics = body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
    assert [m["name"] for m in metrics] == ["aif_kpi", "aif_kpi_samples"]
    assert all("unit" not in m for m in metrics)       # a "1" unit would rename them *_ratio
    [value] = metrics[0]["gauge"]["dataPoints"]
    assert value["asDouble"] == 0.75 and value["timeUnixNano"] == "1700000000000000000"
    assert {a["key"]: a["value"]["stringValue"] for a in value["attributes"]}["repo"] == "o/h"
    assert metrics[1]["gauge"]["dataPoints"][0]["asDouble"] == 8.0


def test_credentials_read_the_otel_header_form():
    store = {"endpoint": "https://otlp.example/otlp/", "headers": "Authorization=Basic%20abc%3D"}
    read = lambda account, service: store.get(account)    # noqa: E731
    url, headers = _REAL_CREDENTIALS(env={}, read=read)
    assert url == "https://otlp.example/otlp/v1/metrics" and headers == {"Authorization": "Basic abc="}
    assert _REAL_CREDENTIALS(env={}, read=lambda account, service: None) is None


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_send_reports_dropped_points_and_errors():
    sent = []

    def ok(req, timeout):
        sent.append((req.full_url, dict(req.header_items()), json.loads(req.data)))
        return _Resp(b"{}")
    grafana.send([grafana.Point("x", 1.0, 1)], "https://g/v1/metrics", {"Authorization": "Basic t"}, opener=ok)
    assert sent[0][0] == "https://g/v1/metrics" and sent[0][1]["Content-type"] == "application/json"

    def partial(req, timeout):
        return _Resp(json.dumps({"partialSuccess": {"rejectedDataPoints": "2", "errorMessage": "too old"}}).encode())
    with pytest.raises(RuntimeError, match="dropped 2 points: too old"):
        grafana.send([grafana.Point("x", 1.0, 1)], "https://g", {}, opener=partial)

    def denied(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, io.BytesIO(b"invalid token"))
    with pytest.raises(RuntimeError, match="401: invalid token"):
        grafana.send([grafana.Point("x", 1.0, 1)], "https://g", {}, opener=denied)


def test_push_needs_credentials(world):  # noqa: F811
    out, _ = world
    with pytest.raises(RuntimeError, match="no OTLP credentials"):
        grafana.push(out)
    got = []
    result = grafana.push(out, today=TODAY, creds=("https://g", {}), sender=lambda pts, u, h: got.extend(pts))
    assert result["points"] == len(got) > 0


def test_the_dashboard_covers_every_kpi_and_reads_both_metrics(tmp_path):
    names = {k for k, *_ in grafana.PANELS}
    assert set(weekly.KPI_NAMES) <= names
    assert names - set(weekly.KPI_NAMES) == set(grafana.DEPLOY_KPIS) | {"archived_share"}
    board = json.loads(grafana.write_dashboard(tmp_path / "d.json").read_text())
    assert len(board["panels"]) == len(grafana.PANELS)
    for panel in board["panels"]:
        a, b = (t["expr"] for t in panel["targets"])
        assert a.startswith("max(aif_kpi{") and b.startswith("max(aif_kpi_samples{") and a[12:] == b[20:]
    first = next(p for p in board["panels"] if p["title"] == "First-pass CI rate")
    assert 'repo="$repo"' in first["targets"][0]["expr"] and 'mode="all"' in first["targets"][0]["expr"]
    env = next(v for v in board["templating"]["list"] if v["name"] == "env")
    assert env["current"]["value"] == "prod"


def test_the_command_prints_a_dry_run_and_writes_the_dashboard(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(grafana, "snapshot", lambda out: [grafana.Point("first_pass_ci", 0.8, 5, repo="o/h")])
    assert cli.main(["grafana", "--out", str(tmp_path), "--dry-run"]) == 0
    printed = capsys.readouterr().out
    assert "first_pass_ci" in printed and "repo=o/h" in printed
    assert cli.main(["grafana", "--dashboard", str(tmp_path / "board.json")]) == 0
    assert (tmp_path / "board.json").is_file() and "Import" in capsys.readouterr().out


def test_the_daily_job_sends_the_kpis_after_the_weekly_report(tmp_path, monkeypatch, capsys):
    steps = []
    report = SimpleNamespace(failed=[], lines=lambda: [])
    monkeypatch.setattr(cli, "load", lambda config: SimpleNamespace(
        moved_repos=(), open_store=lambda: "store", exclude_cwd=(), state_path=Path("unused"), issues_repo=None))
    monkeypatch.setattr(derive, "build", lambda store, **kw: report)
    monkeypatch.setattr(review, "review", lambda out, cache, **kw: {"assessed": 0, "unchanged": 0, "failed": []})
    monkeypatch.setattr(weekly, "due", lambda out: steps.append("weekly") and None)
    monkeypatch.setattr(dashboard, "write", lambda out, weeks: steps.append("dashboard") or out / "d.html")
    monkeypatch.setattr(review, "write_page", lambda out: out / "r.html")
    args = SimpleNamespace(config=None, out=str(tmp_path), cache=str(tmp_path / "c"), workers=2, limit=7)
    assert cli.cmd_daily(args) == 0
    assert "grafana: skipped, no OTLP credentials" in capsys.readouterr().out

    monkeypatch.setattr(grafana, "credentials", lambda *a, **k: ("https://g", {}))
    monkeypatch.setattr(grafana, "push", lambda out: steps.append("grafana") or {"points": 3, "kpis": 2})
    steps.clear()
    assert cli.cmd_daily(args) == 0
    assert steps == ["weekly", "grafana", "dashboard"]
    assert "grafana: sent 3 values of 2 KPIs" in capsys.readouterr().out

    monkeypatch.setattr(grafana, "push", lambda out: (_ for _ in ()).throw(RuntimeError("Grafana answered 401")))
    assert cli.cmd_daily(args) == 1
    assert "with failures: grafana" in capsys.readouterr().out

