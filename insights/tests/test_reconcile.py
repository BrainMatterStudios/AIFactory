"""Phase A1: sessions Grafana saw against sessions archived. No real Grafana."""
from __future__ import annotations

import io
import json
import urllib.error
from datetime import UTC, date, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from aif_insights import cli, dashboard, derive, reconcile, review, weekly

NOW = datetime(2026, 12, 3, 6, 30, tzinfo=UTC)
#: Taken at import, before the autouse fixture replaces it for every test.
REAL_CREDENTIALS = reconcile.credentials


def _sessions(tmp_path, ids, agent="claude-code"):
    import duckdb

    src = tmp_path / "s.jsonl"
    src.write_text("\n".join(json.dumps({"agent": agent, "session_id": i, "dt": "2026-12-01"}) for i in ids))
    duckdb.sql(f"COPY (SELECT * FROM read_json_auto('{src}')) TO '{tmp_path / 'sessions'}' "
               "(FORMAT parquet, PARTITION_BY (dt))")


class FakeGrafana:
    """Answers the session query: `days` maps the end of each queried window
    (ms) to the session ids seen; any other window is the active check."""

    def __init__(self, days: dict[date, list[str]], active=()):
        self.days, self.active, self.exprs = days, list(active), []

    def __call__(self, path, body):
        assert path == "/api/ds/query"
        [query] = body["queries"]
        self.exprs.append(query["expr"])
        end = datetime.fromtimestamp(int(body["to"]) / 1000, UTC)
        window = int(query["expr"].rsplit("[", 1)[1].split("s]")[0])
        ids = self.days.get(end.date(), []) if window == 86400 and end.hour == 0 else self.active
        frames = [{"schema": {"fields": [{"name": "Time"}, {"name": "Value", "labels": {"session_id": i}}]},
                   "data": {"values": [[0], [1]]}} for i in ids]
        return {"results": {"A": {"frames": frames}}}


def test_each_day_counts_archived_missing_and_in_progress(tmp_path):
    _sessions(tmp_path, ["a", "b", "c", "late"])
    grafana = FakeGrafana({
        date(2026, 12, 2): ["a", "b", "gone"],          # the window 12-01 00:00 to 12-02 00:00
        date(2026, 12, 3): ["c", "running", "late"],    # 12-02
    }, active=["running", "late"])
    rows = reconcile.run(tmp_path, 2, post=grafana, now=NOW)
    first, second = rows
    assert first == {"day": "2026-12-01", "seen": 3, "in_progress": 0, "archived": 2,
                     "missing": ["gone"], "share": 0.6667}
    # "running" is still active, so it is not missing yet; "late" is active but
    # already archived, so it counts as archived.
    assert (second["seen"], second["in_progress"], second["archived"], second["missing"], second["share"]) \
        == (3, 1, 2, [], 1.0)
    assert all('aif_purpose != "review"' in e and 'aif_purpose != "benchmark"' in e for e in grafana.exprs)


def test_only_claude_code_sessions_count_as_archived(tmp_path):
    _sessions(tmp_path, ["x"], agent="codex")
    [row] = reconcile.run(tmp_path, 1, post=FakeGrafana({date(2026, 12, 3): ["x"]}), now=NOW)
    assert row["missing"] == ["x"]


def test_results_are_kept_and_remeasured(tmp_path):
    _sessions(tmp_path, ["a"])
    old = {"2026-11-20": {"day": "2026-11-20", "seen": 1, "in_progress": 0, "archived": 1,
                          "missing": [], "share": 1.0}}
    (tmp_path / reconcile.RESULTS).write_text(json.dumps(old))
    reconcile.run(tmp_path, 1, post=FakeGrafana({date(2026, 12, 3): ["a", "b"]}), now=NOW)
    rows = reconcile.run(tmp_path, 1, post=FakeGrafana({date(2026, 12, 3): ["a"]}), now=NOW)
    assert [r["day"] for r in rows] == ["2026-11-20", "2026-12-02"]   # older days stay as recorded
    assert rows[-1]["missing"] == [] and rows[-1]["share"] == 1.0     # a late upload fills its gap


def _row(day, share):
    return {"day": day, "seen": 0 if share is None else 100, "in_progress": 0, "archived": 0,
            "missing": [], "share": share}


def test_the_exit_test_needs_seven_consecutive_days_at_the_target():
    days = [f"2026-12-{d:02d}" for d in range(1, 9)]
    assert reconcile.exit_test([_row(d, 1.0) for d in days])[0]
    assert reconcile.exit_test([_row(d, None if d.endswith("05") else 0.995) for d in days])[0]  # no sessions
    low = [_row(d, 0.98 if d.endswith("04") else 1.0) for d in days]
    ok, text = reconcile.exit_test(low)
    assert not ok and "4 consecutive day(s)" in text
    gap = [_row(d, 1.0) for d in days if not d.endswith("06")]                      # a day not measured
    assert not reconcile.exit_test(gap)[0]


def test_a_query_error_and_missing_credentials_are_reported(tmp_path, monkeypatch):
    _sessions(tmp_path, ["a"])
    with pytest.raises(RuntimeError, match="no Grafana credentials"):
        reconcile.run(tmp_path, 1, now=NOW)

    def broken(path, body):
        return {"results": {"A": {"error": "maximum of series (500) reached"}}}
    with pytest.raises(RuntimeError, match="series"):
        reconcile.run(tmp_path, 1, post=broken, now=NOW)


def test_credentials_come_from_the_environment_first():
    keychain = {"url": "https://k.grafana.net/", "token": "kt"}
    def read(account, service):
        assert service == reconcile.GRAFANA_SERVICE
        return keychain.get(account)
    assert REAL_CREDENTIALS(env={}, read=read) == ("https://k.grafana.net", "kt")
    assert REAL_CREDENTIALS(env={"AIF_GRAFANA_URL": "https://e", "AIF_GRAFANA_TOKEN": "et"}, read=read) \
        == ("https://e", "et")
    assert REAL_CREDENTIALS(env={}, read=lambda account, service: None) is None


def test_the_command_prints_the_table_and_the_exit_test(tmp_path, monkeypatch, capsys):
    _sessions(tmp_path, ["a"])
    real_run = reconcile.run
    monkeypatch.setattr(reconcile, "run", lambda out, days: real_run(
        out, days, post=FakeGrafana({date(2026, 12, 3): ["a", "z"]}), now=NOW))
    assert cli.main(["reconcile", "--out", str(tmp_path), "--days", "1"]) == 0
    text = capsys.readouterr().out
    assert "2026-12-02" in text and "50.0%" in text and "not yet passed" in text and "missing on 2026-12-02: z" in text


def test_the_daily_job_reconciles_after_the_prs_and_skips_without_credentials(tmp_path, monkeypatch, capsys):
    steps = []
    report = SimpleNamespace(failed=[], lines=lambda: [])
    monkeypatch.setattr(cli, "load", lambda config: SimpleNamespace(
        moved_repos=(), open_store=lambda: "store", exclude_cwd=(), state_path=Path("unused"), issues_repo=None))
    monkeypatch.setattr(derive, "build", lambda store, **kw: steps.append("extract") or report)
    monkeypatch.setattr(review, "review", lambda out, cache, **kw: steps.append("review")
                        or {"assessed": 0, "unchanged": 0, "failed": []})
    monkeypatch.setattr(weekly, "due", lambda out: None)
    monkeypatch.setattr(dashboard, "write", lambda out, weeks: out / "d.html")
    monkeypatch.setattr(review, "write_page", lambda out: out / "r.html")
    args = SimpleNamespace(config=None, out=str(tmp_path), cache=str(tmp_path / "c"), workers=2, limit=7)
    assert cli.cmd_daily(args) == 0
    assert "reconcile: skipped, no Grafana credentials" in capsys.readouterr().out

    monkeypatch.setattr(reconcile, "credentials", lambda *a, **k: ("https://g", "t"))
    monkeypatch.setattr(reconcile, "run", lambda out: steps.append("reconcile") or [_row("2026-12-02", 1.0)])
    assert cli.cmd_daily(args) == 0
    assert steps[-2:] == ["reconcile", "review"]
    assert "reconcile: A1 exit test not yet passed: 1 consecutive day(s)" in capsys.readouterr().out

    monkeypatch.setattr(reconcile, "run", lambda out: (_ for _ in ()).throw(RuntimeError("Grafana answered 401")))
    assert cli.cmd_daily(args) == 1
    assert "with failures: reconcile" in capsys.readouterr().out


class _Opener:
    """Answers 503 `busy` times, then the result."""

    def __init__(self, busy: int, code: int = 503) -> None:
        self.busy, self.code, self.calls = busy, code, 0

    def __call__(self, req, timeout):
        self.calls += 1
        if self.calls <= self.busy:
            raise urllib.error.HTTPError(req.full_url, self.code, "x", {}, io.BytesIO(b'{"code":"Loading"}'))
        return io.BytesIO(b'{"ok": 1}')


def test_the_query_waits_while_a_sleeping_stack_wakes_up():
    waits = []
    opener = _Opener(busy=2)
    post = reconcile.poster("https://g", "t", tries=4, wait_s=5, sleep=waits.append, opener=opener)
    assert post("/api/ds/query", {}) == {"ok": 1}
    assert (opener.calls, waits) == (3, [5, 5])


def test_the_query_gives_up_after_its_tries_and_on_other_errors():
    waits = []
    post = reconcile.poster("https://g", "t", tries=3, wait_s=5, sleep=waits.append, opener=_Opener(busy=9))
    with pytest.raises(RuntimeError, match="Grafana answered 503"):
        post("/q", {})
    assert waits == [5, 5]
    opener = _Opener(busy=1, code=401)
    post = reconcile.poster("https://g", "t", sleep=waits.append, opener=opener)
    with pytest.raises(RuntimeError, match="Grafana answered 401"):
        post("/q", {})
    assert opener.calls == 1
