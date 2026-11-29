"""Phase A3 step 4: the weekly report. Fixed tables, a fake model call."""
from __future__ import annotations

import json
from datetime import date
from types import SimpleNamespace

import pytest

from aif_insights import assess, cli, dashboard, derive, review, weekly

TODAY = date(2026, 11, 29)            # a Sunday: the last complete week is W47
W47, W46 = "2026-11-16", "2026-11-09"


def _session(sid, day, user="u", agent="codex", wait=0.0, active=60.0, corrections=0):
    return {"agent": agent, "user": user, "session_id": sid, "mode": "interactive", "kind": "agent",
            "first_ts": f"{day}T10:00:00Z", "dt": day, "corrections": corrections, "interrupts": 0,
            "autonomy_span_min": 5.0, "abandoned": False, "tool_errors": 1, "tool_calls": 10,
            "test_loops": 0, "wait_min": wait, "active_min": active, "cost_usd": 1.0}


def _record(key, day, struggles=(), user="u"):
    return {"key": key, "agent": key.split("-")[0], "user": user, "mode": "interactive", "project": "p",
            "first_ts": f"{day}T10:00:00Z", "answer": {
                "task": {"kind": "feature", "summary": "add <retry>", "repo_area": "a"},
                "reasoning": "The tests kept failing [2].",
                "outcome": {"status": "partial" if struggles else "completed", "evidence": "", "evidence_lines": []},
                "struggles": [{"category": c, "turn_range": list(r), "description": "CI flaked",
                               "why_costly": "reruns", "evidence_lines": [2], "root_cause": cause,
                               "fix_hint": "retry once"} for c, cause, r in struggles],
                "human_corrections_justified": "n/a", "confidence": "high"}}


@pytest.fixture
def world(tmp_path):
    import duckdb

    rows = [_session("a", "2026-11-17", wait=120, corrections=2), _session("b", "2026-11-18"),
            _session("c", "2026-11-10", corrections=0), _session("d", "2026-10-01")]
    (tmp_path / "rows.jsonl").write_text("\n".join(json.dumps(r) for r in rows))
    duckdb.sql(f"COPY (SELECT * FROM read_json_auto('{tmp_path / 'rows.jsonl'}')) TO "
               f"'{tmp_path / 'sessions'}' (FORMAT parquet, PARTITION_BY (dt))")
    digests = tmp_path / "reviews" / "digests"
    digests.mkdir(parents=True)
    # 10:00 -> 10:05 work, 10:05 -> 11:05 a wait, 11:05 -> 11:08 work
    (digests / "codex-a.txt").write_text("TIMELINE\n[1] 10:00 PERSON: go\n[2] 10:05 TEST failed\n"
                                         "[3] 11:05 PERSON: again\n[4] 11:08 TEST failed\n")
    records = [_record("codex-a", W47, [("flaky_ci", "tooling", (1, 4)), ("test_loop", "tooling", (2, 4))]),
               _record("codex-b", "2026-11-18"),
               _record("codex-c", W46, [("flaky_ci", "tooling", (1, 2))]),
               _record("codex-e", "2026-10-26", [("flaky_ci", "tooling", (1, 2))]),
               _record("codex-old", "2026-09-01", [("flaky_ci", "tooling", (1, 2))])]
    return tmp_path, records


def _call(answer):
    calls = []

    def call(model, text, *, system, schema, raw):
        calls.append((model, json.loads(text), system, schema, raw))
        return {"answer": answer, "list_cost_usd": 0.5}
    return call, calls


ANSWER = {"summary": "CI flaked <often>.", "changes": [
    {"kpi": "wait_per_active_hour", "who": "codex interactive", "direction": "worse", "detail": "1.0 vs 0",
     "likely_cause": ""}],
    "proposals": [{"title": "Retry flaky CI once", "change_kind": "claude_md", "change": "Add a rule.",
                   "struggle": "flaky_ci", "kpi": "struggle_minutes", "expected": "down",
                   "evidence_sessions": ["codex-a", "codex-made-up"], "why": "It recurs."}],
    "caveats": "Small samples."}


def test_the_week_is_the_last_complete_one_unless_named():
    assert weekly.week_of(None, TODAY) == (date(2026, 11, 16), "2026-W47")
    assert weekly.week_of(None, date(2026, 11, 30)) == (date(2026, 11, 23), "2026-W48")
    assert weekly.week_of("2026-W01") == (date(2025, 12, 29), "2026-W01")
    with pytest.raises(ValueError):
        weekly.week_of("2026-48")


def test_minutes_skip_waits_and_count_overlaps_once():
    clock = {1: 600, 2: 605, 3: 665, 4: 668, 5: 1439, 6: 2}
    assert weekly.covered_minutes([(1, 4)], clock) == 8           # the 60-minute gap is a wait
    assert weekly.covered_minutes([(1, 4), (2, 4)], clock) == 8   # overlapping ranges count once
    assert weekly.covered_minutes([(5, 6)], clock) == 3           # past midnight
    assert weekly.struggle_minutes({"turn_range": []}, clock) == 0


def test_gather_compares_the_week_with_the_weeks_before(world):
    out, records = world
    facts = weekly.gather(out, today=TODAY, records=records)
    assert (facts["week"], facts["from"], facts["to"]) == ("2026-W47", W47, "2026-11-22")
    [kpi] = facts["session_kpis"]
    assert kpi["sessions"] == {"this_week": 2, "before": 1.0} and kpi["weeks_before"] == 1
    assert kpi["correction_loops"] == {"this_week": 1.0, "before": 0.0}
    [wait] = facts["waiting"]
    assert wait["wait_h"]["this_week"] == 2.0 and wait["active_h"]["this_week"] == 2.0
    assert "user" not in wait and all("user" not in c for c in facts["reviews"]["costly_sessions"])
    r = facts["reviews"]
    assert r["this_week"]["reviewed"] == 2 and r["this_week"]["completed_rate"] == 0.5
    assert r["weeks_before"]["reviewed"] == 2            # codex-c and codex-e; codex-old is outside
    flaky = next(s for s in r["struggles"] if s["struggle"] == "flaky_ci")
    assert (flaky["sessions"], flaky["minutes"], flaky["sessions_in_window"]) == (1, 8, 3)
    assert r["struggle_minutes"] == 8                    # the two struggles of codex-a overlap
    assert [c["session"] for c in r["costly_sessions"]] == ["codex-a"]
    assert sorted(r["spot_check"]) == ["codex-a", "codex-b"]
    assert weekly.gather(out, today=TODAY, records=records)["reviews"]["spot_check"] == r["spot_check"]


def test_findings_are_recurring_struggles_with_numbers_only(world, monkeypatch):
    out, records = world
    monkeypatch.setattr(weekly, "FINDING_MIN_MINUTES", 8)
    facts = weekly.gather(out, today=TODAY, records=records)
    [found] = weekly.findings(facts, ANSWER)
    assert found["name"] == "agent-struggle:flaky_ci/tooling" and found["verdict"] == "WARN"
    ev = found["evidence"]
    assert ev["fingerprint_on"] == ["struggle", "root_cause"] and ev["sessions_in_5_weeks"] == 3
    assert ev["proposals"] == "Retry flaky CI once"
    text = json.dumps(found)
    assert "CI flaked" not in text and "tests kept failing" not in text and "/Users/" not in text
    monkeypatch.setattr(weekly, "FINDING_MIN_MINUTES", 9)   # 8 minutes this week: too little to file
    assert weekly.findings(facts, ANSWER) == []


def test_write_makes_one_call_and_checks_the_answer(world, monkeypatch):
    out, records = world
    monkeypatch.setattr(review, "load", lambda o: records)
    call, calls = _call(json.loads(json.dumps(ANSWER)))
    monkeypatch.setattr(weekly, "FINDING_MIN_MINUTES", 0)
    result = weekly.write(out, "2026-W47", call=call)
    [(model, facts, system, schema, raw)] = calls
    assert model == weekly.WEEKLY_MODEL and raw and schema is weekly.REPORT_SCHEMA and "proposals" in system
    assert facts["week"] == "2026-W47"
    assert any("not in the facts" in n for n in result["notes"]) and any("1 proposals" in n for n in result["notes"])
    doc = json.loads((out / "weekly" / "2026-W47.json").read_text())
    assert doc["answer"]["proposals"][0]["evidence_sessions"] == ["codex-a"]
    page = (out / "weekly" / "2026-W47.html").read_text()
    assert "CI flaked &lt;often&gt;." in page and 'href="../reviews.html#codex-a"' in page
    assert "Retry flaky CI once" in (out / "weekly" / "2026-W47.md").read_text()
    assert json.loads((out / "weekly" / "findings.json").read_text())[0]["evidence"]["week"] == "2026-W47"
    assert weekly.latest(out).name == "2026-W47.html"
    assert weekly.due(out, TODAY) is None and weekly.due(out, date(2026, 11, 30)) == "2026-W48"


def test_facts_only_makes_no_model_call(world, monkeypatch):
    out, records = world
    monkeypatch.setattr(review, "load", lambda o: records)
    monkeypatch.setattr(weekly, "FINDING_MIN_MINUTES", 0)
    result = weekly.write(out, "2026-W47", call=lambda *a, **k: pytest.fail("no call expected"), facts_only=True)
    assert result["findings"] == 1 and (out / "weekly" / "2026-W47.facts.json").is_file()
    assert weekly.latest(out) is None


def test_the_kpi_queries_are_limited_to_the_report_window():
    assert "'{since}'::TIMESTAMPTZ" in weekly.SESSION_SQL and "now()" not in weekly.SESSION_SQL
    assert "'{since}'::TIMESTAMPTZ" in weekly.PR_SQL and "now()" not in weekly.PR_SQL
    with pytest.raises(RuntimeError):
        weekly._ranged("SELECT 1", "first_ts")


def test_no_struggle_category_or_kpi_outside_the_rubric():
    props = weekly.REPORT_SCHEMA["properties"]["proposals"]["items"]["properties"]
    assert props["struggle"]["enum"][1:] == list(assess.STRUGGLES)
    assert set(props["kpi"]["enum"]) == set(weekly.KPI_NAMES)


def _daily_world(tmp_path, monkeypatch):
    report = SimpleNamespace(failed=[], lines=lambda: ["sessions 3"])
    monkeypatch.setattr(cli, "load", lambda config: SimpleNamespace(open_store=lambda: "store"))
    monkeypatch.setattr(derive, "build", lambda store, **kw: report)
    monkeypatch.setattr(review, "review", lambda out, cache, **kw: {"assessed": 0, "unchanged": 3, "failed": []})
    monkeypatch.setattr(dashboard, "write", lambda out, weeks: out / "d.html")
    monkeypatch.setattr(review, "write_page", lambda out: out / "r.html")
    return SimpleNamespace(config=None, out=str(tmp_path), cache=str(tmp_path / "c"), workers=2, limit=7)


def test_daily_writes_the_weekly_report_when_it_is_due(tmp_path, monkeypatch, capsys):
    args = _daily_world(tmp_path, monkeypatch)
    written = []
    monkeypatch.setattr(weekly, "due", lambda out: "2026-W47")
    monkeypatch.setattr(weekly, "write", lambda out, label: written.append(label) or {
        "html": "w.html", "proposals": 4, "findings": 2})
    assert cli.cmd_daily(args) == 0 and written == ["2026-W47"]
    assert "weekly report 2026-W47 written to w.html (4 proposals, 2 findings)" in capsys.readouterr().out
    monkeypatch.setattr(weekly, "due", lambda out: None)
    written.clear()
    assert cli.cmd_daily(args) == 0 and written == []


def test_a_failed_weekly_report_fails_the_daily_run_but_not_the_pages(tmp_path, monkeypatch, capsys):
    args = _daily_world(tmp_path, monkeypatch)
    monkeypatch.setattr(weekly, "due", lambda out: "2026-W47")

    def boom(out, label):
        raise RuntimeError("usage limit")
    monkeypatch.setattr(weekly, "write", boom)
    assert cli.cmd_daily(args) == 1
    out = capsys.readouterr().out
    assert "weekly report 2026-W47 failed: RuntimeError: usage limit" in out and "with failures: weekly" in out
    assert "dashboard written" in out

