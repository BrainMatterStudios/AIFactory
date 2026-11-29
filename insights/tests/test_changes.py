"""Phase L3: each shipped change's KPI before and after. Fixed tables."""
from __future__ import annotations

import json
import re
from datetime import date

import pytest

from aif_insights import changes, cli, derive, weekly

SHIPPED = date(2026, 11, 16)
UNTIL = date(2026, 11, 30)          # 14 days after


def _session(sid, day, corrections=0):
    return {"agent": "claude-code", "user": "u", "session_id": sid, "mode": "interactive", "kind": "agent",
            "first_ts": f"{day}T10:00:00Z", "dt": day, "corrections": corrections, "interrupts": 0,
            "autonomy_span_min": 5.0, "abandoned": False, "tool_errors": 1, "tool_calls": 10,
            "test_loops": 0, "wait_min": 0.0, "active_min": 60.0, "cost_usd": 1.0, "attention_min": 2.0}


def _pr(repo, number, day, green, docs=False):
    return {"repo": repo, "number": number, "created_at": f"{day}T12:00:00Z", "merged_at": f"{day}T13:00:00Z",
            "docs_only": docs, "first_ci_green": green, "rework": False, "lead_time_h": 1.0}


def _record(sid, day, struggles):
    return {"key": f"claude-code-{sid}", "agent": "claude-code", "user": "u", "session_id": sid,
            "first_ts": f"{day}T10:00:00Z", "answer": {
                "task": {"summary": "t"}, "reasoning": "",
                "outcome": {"status": "partial" if struggles else "completed"},
                "struggles": [{"category": "test_loop", "root_cause": "tooling", "turn_range": [1, 2],
                               "description": "d", "why_costly": "w", "fix_hint": "f"}
                              for _ in range(struggles)]}}


def _copy(tmp, name, rows, partition=False):
    import duckdb

    src = tmp / f"{name}.jsonl"
    src.write_text("\n".join(json.dumps(r) for r in rows))
    target = tmp / (name if partition else f"{name}.parquet")
    opts = "FORMAT parquet, PARTITION_BY (dt)" if partition else "FORMAT parquet"
    duckdb.sql(f"COPY (SELECT * FROM read_json_auto('{src}')) TO '{target}' ({opts})")


@pytest.fixture
def world(tmp_path):
    """One repository ("o/h"): 2 of 5 PRs green first time in the 4 weeks before the
    change, 4 of 5 since. Another repository, a docs-only PR and a PR older
    than the window must not count."""
    before, after = "2026-11-02", "2026-11-20"
    sessions = [_session("b", before, corrections=2), _session("a", after),
                _session("x", before, corrections=9), _session("old", "2026-09-01")]
    prs = ([_pr("o/h", n, before, n <= 2) for n in range(1, 6)]
           + [_pr("o/h", n, after, n <= 13) for n in range(10, 15)]
           + [_pr("o/h", 20, before, True, docs=True), _pr("o/x", 30, before, True), _pr("o/h", 40, "2026-09-01", True)])
    who = {"o/x": "x"}
    links = [{"agent": "claude-code", "user": "u", "repo": p["repo"], "number": p["number"], "how": "pr-link",
              "weight": 1.0, "session_id": who.get(p["repo"], "old" if p["number"] == 40 else
                                                   ("b" if p["created_at"] < "2026-11-16" else "a"))}
             for p in prs]
    _copy(tmp_path, "sessions", sessions, partition=True)
    _copy(tmp_path, "prs", prs)
    _copy(tmp_path, "links", links)
    digests = tmp_path / "reviews" / "digests"
    digests.mkdir(parents=True)
    for sid in ("a", "b"):
        (digests / f"claude-code-{sid}.txt").write_text("[1] 10:00 PERSON: go\n[2] 10:06 TEST failed\n")
    records = [_record("b", before, 1), _record("a", after, 0), _record("x", before, 0)]
    return tmp_path, records


def _registry(tmp_path, *entries):
    body = "\n".join("[[change]]\n" + "\n".join(f"{k} = {v}" for k, v in e.items()) for e in entries)
    path = tmp_path / "changes.toml"
    path.write_text(body)
    return path


def _entry(**over):
    base = {"id": '"pre-push-checks"', "title": '"Block pushes that fail the known checks"', "repo": '"o/h"',
            "kpi": '"first_pass_ci"', "shipped": SHIPPED.isoformat(), "pr": '"o/h#99"'}
    return {**base, **over}


def test_a_pr_kpi_counts_only_the_changes_repository(world):
    out, records = world
    [row] = changes.measure(out, UNTIL, registry=_registry(out, _entry()), records=records)
    assert (row["before"], row["before_n"]) == (0.4, 5)        # docs-only, o/x and the old PR are out
    assert (row["after"], row["after_n"]) == (0.8, 5)
    assert row["verdict"] == "better" and row["after_days"] == 14 and row["pr"] == "o/h#99"


def test_session_and_review_kpis_use_the_sessions_linked_to_the_repository(world):
    out, records = world
    reg = _registry(out, _entry(id='"corr"', kpi='"correction_loops"'), _entry(id='"smooth"', kpi='"smooth_rate"'),
                    _entry(id='"mins"', kpi='"struggle_minutes"'), _entry(id='"all"', repo='"*"', kpi='"correction_loops"'))
    rows = {r["id"]: r for r in changes.measure(out, UNTIL, registry=reg, records=records)}
    assert (rows["corr"]["before"], rows["corr"]["before_n"], rows["corr"]["after"]) == (2.0, 1, 0.0)
    assert rows["all"]["before"] == 5.5                         # o/x's session counts for "*"
    assert (rows["smooth"]["before"], rows["smooth"]["after"]) == (0.0, 1.0)
    assert (rows["mins"]["before"], rows["mins"]["after"]) == (6.0, 0.0)
    assert all(r["verdict"] == "too early" for r in rows.values())   # one session since: too few


def test_verdicts():
    assert changes.verdict("first_pass_ci", 0.5, 0.8, 10, 14) == "better"
    assert changes.verdict("lead_time_h", 1.0, 2.0, 10, 14) == "worse"
    assert changes.verdict("first_pass_ci", 0.80, 0.82, 10, 14) == "about the same"
    assert changes.verdict("first_pass_ci", 0.5, 0.8, 10, 6) == "too early"
    assert changes.verdict("first_pass_ci", 0.5, 0.8, 4, 14) == "too early"
    assert changes.verdict("first_pass_ci", None, 0.8, 10, 14) == "no baseline"


def test_future_changes_are_left_out_and_missing_links_reported(world, tmp_path):
    out, records = world
    reg = _registry(out, _entry(shipped="2026-12-07"))
    assert changes.measure(out, UNTIL, registry=reg, records=records) == []
    (out / "links.parquet").unlink()
    [row] = changes.measure(out, UNTIL, registry=_registry(out, _entry()), records=records)
    assert row["verdict"] == "no data" and "aif-insights github" in row["note"]
    assert changes.load(tmp_path / "missing.toml") == []


@pytest.mark.parametrize(("over", "message"), [
    ({"kpi": '"happiness"'}, "unknown KPI"),
    ({"shipped": '"2026-11-16"'}, "without quotes"),
    ({"repo": '"name-only"'}, "owner/name"),
    ({"title": '""'}, "missing title"),
])
def test_a_bad_entry_is_refused_by_name(tmp_path, over, message):
    with pytest.raises(ValueError, match=message):
        changes.load(_registry(tmp_path, _entry(**over)))
    with pytest.raises(ValueError, match="used twice"):
        changes.load(_registry(tmp_path, _entry(), _entry()))


def test_the_formulas_are_the_kpi_queries_own():
    sql = re.sub(r"\s+", " ", derive.KPI_SQL)
    for kpi, (value, _) in changes.SESSION_KPIS.items():
        assert value.replace(" / {weeks}", "") + f" AS {kpi}" in sql, kpi
    sql = re.sub(r"\s+", " ", derive.PR_KPI_SQL)
    for kpi, (value, _) in changes.PR_KPIS.items():
        assert f"{value} AS {kpi}" in sql, kpi
    assert set(changes.SESSION_KPIS) | set(changes.PR_KPIS) | set(changes.REVIEW_KPIS) == set(weekly.KPI_NAMES)


def test_the_weekly_report_shows_the_shipped_changes(world):
    out, records = world
    facts = weekly.gather(out, "2026-W48", records=records, registry=_registry(out, _entry()))
    [row] = facts["shipped_changes"]
    assert row["after_n"] == 5 and row["verdict"] == "better"
    doc = {"facts": facts, "model": "m", "written_at": "2026-11-30T06:30:00",
           "answer": {"summary": "", "changes": [], "proposals": [], "caveats": ""}}
    assert "| Block pushes that fail the known checks | o/h | first_pass_ci (up is better) |" in weekly.markdown(doc)
    assert "<td>better</td>" in weekly.page(doc)
    assert "shipped_changes" in weekly.REPORT_SYSTEM


def test_costly_sessions_name_the_repositories_their_prs_went_to(world):
    out, records = world
    facts = weekly.gather(out, "2026-W45", records=records, registry=out / "none.toml")
    [costly] = facts["reviews"]["costly_sessions"]
    assert costly["session"] == "claude-code-b" and costly["repos"] == ["o/h"]
    assert facts["shipped_changes"] == []


def test_the_changes_command_prints_the_table(world, capsys):
    out, _ = world
    reg = _registry(out, _entry(kpi='"lead_time_h"'))
    assert cli.main(["changes", "--out", str(out), "--registry", str(reg)]) == 0
    text = capsys.readouterr().out
    assert "pre-push-checks" in text and "lead_time_h (down is better)" in text and "1.0 (5)" in text
