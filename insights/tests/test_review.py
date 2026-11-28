"""Phase A3 step 3: every session judged, with reasoning. Fake model calls only."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from aif_insights import assess, calibrate, review

ROWS = [{"agent": "codex", "user": "u", "session_id": f"s{i}", "mode": "interactive", "project": "p",
         "first_ts": f"2026-11-2{i}T10:00:00Z", "active_min": 5.0, "tool_calls": 3, "pr_opened": False}
        for i in range(3)]


def _answer(outcome="completed", struggles=()):
    return {"task": {"kind": "feature", "summary": "add <retry>", "repo_area": "a"},
            "reasoning": "The person asked for a retry [1] and the tests passed [3].",
            "outcome": {"status": outcome, "evidence": "tests pass [3]", "evidence_lines": [3]},
            "struggles": [{"category": c, "turn_range": [2, 3], "description": "d", "why_costly": "w",
                           "evidence_lines": [2], "root_cause": r, "fix_hint": f"hint {c}"}
                          for c, r in struggles],
            "human_corrections_justified": "n/a", "confidence": "high"}


@pytest.fixture
def world(tmp_path, monkeypatch):
    texts = {r["session_id"]: f"SESSION {r['session_id']}\nTIMELINE\n[1] 10:00 PERSON: go\n[2] 10:01 AGENT: x\n"
             f"[3] 10:02 TEST ok\nFINAL AGENT MESSAGE: done" for r in ROWS}
    monkeypatch.setattr(review, "candidates", lambda out, user=None: ROWS)
    monkeypatch.setattr(calibrate, "load_session", lambda cache, agent, user, sid: sid)
    monkeypatch.setattr(calibrate, "digest", lambda session, row: texts[session])
    calls = []

    def call(model, digest):
        calls.append(digest.split("\n")[0])
        outcome = "failed" if "s1" in digest.split("\n")[0] else "completed"
        struggles = (("test_loop", "tooling"),) if outcome == "failed" else ()
        return {"answer": _answer(outcome, struggles), "stop_reason": "end_turn", "input_tokens": 1,
                "output_tokens": 1, "list_cost_usd": 0.0, "via": "claude-code"}
    return tmp_path, texts, calls, call


def test_review_skips_unchanged_sessions_and_redoes_changed_ones(world):
    out, texts, calls, call = world
    first = review.review(out, out, call=call, workers=2)
    assert first["assessed"] == 3 and first["unchanged"] == 0 and len(calls) == 3
    calls.clear()
    assert review.review(out, out, call=call)["unchanged"] == 3 and calls == []
    texts["s2"] += "\n[4] 10:05 PERSON: one more thing"
    assert review.review(out, out, call=call)["assessed"] == 1 and calls == ["SESSION s2"]
    record = json.loads((out / "reviews" / f"rubric={assess.PROMPT_VERSION}" / assess.DEFAULT_MODEL
                         / "codex-s2.json").read_text())
    assert record["digest_sha"] == review._sha(texts["s2"]) and record["model"] == assess.DEFAULT_MODEL
    assert (out / "reviews" / "digests" / "codex-s2.txt").read_text() == texts["s2"]


def test_failures_are_reported_and_retried(world):
    out, _, calls, call = world

    def flaky(model, digest):
        if "s0" in digest.split("\n")[0]:
            raise RuntimeError("usage limit")
        return call(model, digest)
    result = review.review(out, out, call=flaky)
    assert result["failed"] == ["codex-s0: RuntimeError: usage limit"] and result["assessed"] == 2
    calls.clear()
    assert review.review(out, out, call=call)["assessed"] == 1 and calls == ["SESSION s0"]


def test_limit_caps_model_calls_newest_first(world):
    out, _, calls, call = world
    assert review.review(out, out, call=call, limit=1)["assessed"] == 1 and calls == ["SESSION s0"]


def test_table_kpis_and_counts(world):
    out, _, _, call = world
    review.review(out, out, call=call)
    import duckdb
    rows = duckdb.sql(f"SELECT session_id, outcome, smooth, primary_struggle "
                      f"FROM '{out / 'reviews.parquet'}' ORDER BY 1").fetchall()
    assert rows == [("s0", "completed", True, "none"), ("s1", "failed", False, "test_loop"),
                    ("s2", "completed", True, "none")]
    tops = review.top_counts(review.load(out), weeks=4, now=datetime(2026, 11, 28, tzinfo=UTC))
    assert tops["struggles"] == [("test_loop", 1)] and tops["pairs"] == [("test_loop ← tooling", 1)]
    assert tops["fix_hints"] == ["test_loop: hint test_loop"]
    assert review.top_counts(review.load(out), weeks=1, now=datetime(2027, 1, 1, tzinfo=UTC))["struggles"] == []


def test_page_links_cited_lines_to_the_digest_and_escapes(world):
    out, _, _, call = world
    review.review(out, out, call=call)
    page = review.write_page(out).read_text()
    assert 'href="#codex-s0-L3">[3]</a>' in page and 'id="codex-s0-L3"' in page
    assert "add &lt;retry&gt;" in page and "add <retry>" not in page
    assert 'data-outcome="failed"' in page and "3 agent sessions" in page


def test_dashboard_shows_the_review_section(world, monkeypatch):
    out, _, _, call = world
    review.review(out, out, call=call)
    from aif_insights import dashboard
    monkeypatch.setattr(dashboard, "kpis", lambda out, weeks: ([], []))
    monkeypatch.setattr(dashboard, "batch_calls", lambda out, weeks: ([], []))
    monkeypatch.setattr(review, "review_kpis", lambda out, weeks: (
        ["week", "agent", "mode", "reviewed", "completed_rate", "not_done_rate", "smooth_rate"],
        [("2026-11-23", "codex", "interactive", 3, 0.67, 0.33, 0.67)]))
    html = dashboard.render(out, weeks=520)
    assert "Session reviews" in html and "Went smoothly" in html and 'href="reviews.html"' in html


def test_consistency_against_the_baseline(tmp_path):
    folder = tmp_path / "assessments" / "rubric=vX"
    folder.mkdir(parents=True)
    for model, outcomes in zip(assess.CONSISTENCY_PAIR, (["completed"] * 10, ["completed"] * 8 + ["failed"] * 2),
                               strict=True):
        (folder / f"{model}.jsonl").write_text("".join(
            json.dumps({"key": f"k{i}", "answer": _answer(o)}) + "\n" for i, o in enumerate(outcomes)))
    c = assess.consistency(tmp_path, "vX")
    assert c["n"] == 10 and c["outcome"] == 0.8 and c["below_baseline"] == ["outcome"] and not c["ok"]
    assert "BELOW the baseline on outcome" in assess.format_consistency(c)
    assert not assess.consistency(tmp_path, "none")["ok"]


def test_sessions_with_nothing_to_judge_are_left_out(world):
    out, texts, calls, call = world
    ROWS_BACKUP = [dict(r) for r in ROWS]
    try:
        ROWS[0]["tool_calls"] = 0
        texts["s0"] = ("SESSION s0\nTIMELINE\n[1] 10:00 PERSON: <command-name>/clear</command-name> "
                       "<command-message>clear</command-message>\nFINAL AGENT MESSAGE: ")
        result = review.review(out, out, call=call)
        assert result["trivial"] == 1 and result["assessed"] == 2 and "SESSION s0" not in calls
        ROWS[1]["tool_calls"] = 0  # no tools, but a real question: still judged
        assert not review.trivial(ROWS[1], texts["s1"])
    finally:
        ROWS[:] = ROWS_BACKUP


def test_a_full_run_drops_stale_answers_but_a_narrowed_run_keeps_others(world, monkeypatch):
    out, _, _, call = world
    review.review(out, out, call=call)
    monkeypatch.setattr(review, "candidates", lambda out, user=None: ROWS[:1])
    assert review.review(out, out, call=call, user="u")["removed"] == 0 and len(review.load(out)) == 3
    result = review.review(out, out, call=call)
    assert result["removed"] == 2 and [r["key"] for r in review.load(out)] == ["codex-s0"]
    assert sorted(p.name for p in (out / "reviews" / "digests").iterdir()) == ["codex-s0.txt"]


def test_review_kpis_roll_shares_over_four_weeks(tmp_path):
    from datetime import timedelta

    import duckdb
    monday = datetime.now(UTC).date() - timedelta(days=datetime.now(UTC).weekday())
    rows = [(monday - timedelta(weeks=1), "completed", True), (monday, "failed", False)]
    duckdb.sql("CREATE TABLE r AS SELECT * FROM (VALUES " + ", ".join(
        f"('{d.isoformat()}T10:00:00Z', 'codex', 'interactive', '{o}', {str(s).lower()})" for d, o, s in rows)
        + ") t(first_ts, agent, mode, outcome, smooth)")
    duckdb.sql(f"COPY r TO '{tmp_path / 'reviews.parquet'}' (FORMAT parquet)")
    cols, got = review.review_kpis(tmp_path, weeks=4)
    last = dict(zip(cols, got[-1], strict=True))
    assert last["reviewed"] == 1 and last["completed_rate"] == 0.5 and last["not_done_rate"] == 0.5
    assert dict(zip(cols, got[0], strict=True))["completed_rate"] == 1.0
