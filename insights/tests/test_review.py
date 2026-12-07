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
    monkeypatch.setattr(calibrate, "read_in_parts", lambda session, row: {
        "digest": texts[session], "parts": [], "opening": "", "closing": ""})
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
    assert '<details class="s" id="codex-s0"' in page and "openHash()" in page  # the weekly report links here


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
    assert "weekly report" not in html
    (out / "weekly").mkdir()
    (out / "weekly" / "2026-W47.html").write_text("report")
    assert 'href="weekly/2026-W47.html">2026-W47</a>' in dashboard.render(out, weeks=520)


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


def _long(monkeypatch, texts, long_ids=("s1",)):
    """Sessions in `long_ids` are read in two parts."""
    def info(session, row):
        if session not in long_ids:
            return {"digest": texts[session], "parts": [], "opening": "", "closing": ""}
        return {"digest": texts[session] + "\n[4] 10:03 AGENT: more", "opening": f"SESSION {session} opening",
                "closing": "CLOSING [4]", "parts": [f"SESSION {session}\nTIMELINE PART 1 OF 2: lines 1-2 of 4",
                                                   f"SESSION {session}\nTIMELINE PART 2 OF 2: lines 3-4 of 4"]}
    monkeypatch.setattr(calibrate, "read_in_parts", info)


def _fake(calls):
    def call(model, text, **kw):
        calls.append((text.splitlines()[0], kw.get("schema") is assess.NOTES_SCHEMA, kw.get("raw", False)))
        if kw.get("schema") is assess.NOTES_SCHEMA:
            return {"answer": {"summary": f"part notes {len(calls)} [3]", "struggles": [
                {"category": "flaky_ci", "line_range": [3, 4], "description": "CI kept failing",
                 "why_costly": "six reruns", "evidence_lines": [3], "root_cause": "external"}]},
                "input_tokens": 10, "output_tokens": 2, "list_cost_usd": 0.01}
        return {"answer": _answer("partial", (("flaky_ci", "external"),)), "stop_reason": "end_turn",
                "input_tokens": 5, "output_tokens": 1, "list_cost_usd": 0.02, "via": "claude-code"}
    return call


def test_a_long_session_gets_notes_per_part_then_one_judgement(world, monkeypatch):
    out, texts, _, _ = world
    _long(monkeypatch, texts)
    calls = []
    result = review.review(out, out, call=_fake(calls), workers=1)
    assert result["assessed"] == 3 and result["in_parts"] == 1
    long_calls = [c for c in calls if "s1" in c[0] or c[0].startswith(("Digest part", "This session"))]
    assert [c[1] for c in long_calls] == [True, True, False]  # two notes, then the rubric
    assert long_calls[0][0] == "Digest part 1 of 2:" and long_calls[2][0].startswith("This session is too long")
    record = json.loads((review._folder(out, assess.DEFAULT_MODEL) / "codex-s1.json").read_text())
    assert record["parts"] == 2 and [n["lines"] for n in record["part_notes"]] == ["lines 1-2", "lines 3-4"]
    assert record["input_tokens"] == 25 and record["list_cost_usd"] == 0.04
    digest = (out / "reviews" / "digests" / "codex-s1.txt").read_text()
    assert digest.endswith("[4] 10:03 AGENT: more")  # the whole timeline is kept for the page
    html_page = review.page(out)
    assert "Read in 2 parts" in html_page and 'href="#codex-s1-L3"' in html_page
    assert review.review(out, out, call=_fake(calls))["unchanged"] == 3


def test_judge_input_carries_the_notes_and_their_lines():
    text = assess.judge_input("OPENING [1]", [{"lines": "lines 1-9", "summary": "set up [2]", "struggles": [
        {"category": "test_loop", "line_range": [4, 8], "description": "same test failed",
         "why_costly": "five reruns", "evidence_lines": [4, 8], "root_cause": "tooling"}]}], "CLOSING [9]")
    assert "PART 1 OF 1 (lines 1-9): set up [2]" in text
    assert "struggle test_loop [4-8]" in text and "Lines: [4], [8]" in text
    assert text.index("OPENING") < text.index("NOTES ON EACH PART") < text.index("CLOSING")


def test_a_second_model_on_long_sessions_feeds_the_consistency_check_not_the_table(world, monkeypatch):
    out, texts, _, _ = world
    _long(monkeypatch, texts, long_ids=("s1", "s2"))
    review.review(out, out, call=_fake([]))
    table = (out / "reviews.parquet").stat().st_mtime_ns
    calls = []
    other = assess.CONSISTENCY_PAIR[1]
    result = review.review(out, out, model=other, long_only=True, call=_fake(calls))
    assert result["assessed"] == 2 and result["table"] is None
    assert (out / "reviews.parquet").stat().st_mtime_ns == table
    c = review.consistency(out)
    assert c["n"] == 2 and c["outcome"] == 1.0 and c["ok"]
    assert review.consistency(out, long_only=False)["n"] == 2  # the short session has no second answer


def test_a_long_session_keeps_its_three_costliest_struggles(world, monkeypatch):
    out, texts, _, _ = world
    _long(monkeypatch, texts)
    many = _fake([])

    def call(model, text, **kw):
        result = many(model, text, **kw)
        if kw.get("schema") is not assess.NOTES_SCHEMA and text.startswith("This session"):
            result["answer"] = _answer("completed", [(c, "tooling") for c in
                                                     ("test_loop", "flaky_ci", "env_setup", "other", "tool_misuse")])
        return result
    review.review(out, out, call=call)
    record = json.loads((review._folder(out, assess.DEFAULT_MODEL) / "codex-s1.json").read_text())
    assert [s["category"] for s in record["answer"]["struggles"]] == ["test_loop", "flaky_ci", "env_setup"]
    assert record["judge"] == assess.PARTS_JUDGE
    short = json.loads((review._folder(out, assess.DEFAULT_MODEL) / "codex-s0.json").read_text())
    assert "judge" not in short  # a session judged whole is not capped


def test_a_newer_judgement_reuses_the_part_notes(world, monkeypatch):
    out, texts, _, _ = world
    _long(monkeypatch, texts)
    review.review(out, out, call=_fake([]))
    path = review._folder(out, assess.DEFAULT_MODEL) / "codex-s1.json"
    record = json.loads(path.read_text())
    record["judge"] = "p1"
    path.write_text(json.dumps(record))
    calls = []
    result = review.review(out, out, call=_fake(calls))
    assert result["assessed"] == 1 and result["unchanged"] == 2
    assert [c[1] for c in calls] == [False]  # no notes call, only the judgement
    assert json.loads(path.read_text())["part_notes"] == record["part_notes"]


def test_struggles_in_the_notes_carry_their_clock_times():
    note = {"lines": "lines 1-9", "summary": "s", "struggles": [
        {"category": "flaky_ci", "line_range": [4, 8], "description": "d", "why_costly": "w",
         "evidence_lines": [4], "root_cause": "external"}]}
    text = assess.judge_input("O", [note], "C", {4: "10:02", 8: "10:40"})
    assert "struggle flaky_ci [4-8] (10:02-10:40, about 38 min)" in text
    assert "about 30 min" in assess.judge_input("O", [note], "C", {4: "23:50", 8: "00:20"})
    assert f"at most {assess.LONG_STRUGGLES}" in text


def test_the_struggle_filter_matches_any_struggle_a_session_lists(world):
    out, _, _, call = world
    review.review(out, out, call=call)
    assert 'data-struggle="test_loop"' in review.page(out) and 'data-struggle="none"' in review.page(out)


def test_opus_makes_the_final_judgement_of_a_long_session(world, monkeypatch):
    out, texts, _, _ = world
    _long(monkeypatch, texts)
    seen, fake = [], _fake([])

    def call(model, text, **kw):
        seen.append((model, "notes" if kw.get("schema") is assess.NOTES_SCHEMA else
                     "judge" if text.startswith("This session") else "whole"))
        return fake(model, text, **kw)
    sonnet, opus = assess.CONSISTENCY_PAIR
    review.review(out, out, call=call, workers=1)
    assert sorted(set(seen)) == [(opus, "judge"), (sonnet, "notes"), (sonnet, "whole")]
    record = json.loads((review._folder(out, sonnet) / "codex-s1.json").read_text())
    assert record["judge_model"] == opus and record["model"] == sonnet
    seen.clear()
    review.review(out, out, model=opus, long_only=True, call=call)
    assert sorted(set(seen)) == [(opus, "judge"), (opus, "notes")]  # the check run varies the notes only


def test_the_page_filters_by_user(world):
    out, _, _, call = world
    review.review(out, out, call=call)
    text = review.page(out)
    assert 'id="f-user"' in text and 'data-user="u"' in text and '"user"' in text


def test_the_long_session_check_says_it_compares_notes(world, monkeypatch):
    out, texts, _, _ = world
    _long(monkeypatch, texts, long_ids=("s1",))
    review.review(out, out, call=_fake([]))
    review.review(out, out, model=assess.CONSISTENCY_PAIR[1], long_only=True, call=_fake([]))
    message = assess.format_consistency(review.consistency(out))
    assert "Opus judging from claude-sonnet-5-5's notes and from claude-opus-5-5's notes agrees" in message
    assert "and claude-opus-5-5 agree on" in assess.format_consistency(review.consistency(out, long_only=False))


def test_stored_reviews_count_only_while_their_session_is_in_the_table(tmp_path):
    duckdb = pytest.importorskip("duckdb")
    folder = review._folder(tmp_path, assess.DEFAULT_MODEL)
    folder.mkdir(parents=True)
    for sid in ("kept", "gone"):
        (folder / f"codex-{sid}.json").write_text(json.dumps({"key": f"codex-{sid}", "agent": "codex",
                                                              "session_id": sid}))
    # No session table yet: every stored review counts.
    assert {r["key"] for r in review.load(tmp_path)} == {"codex-kept", "codex-gone"}
    # The table no longer holds "gone" (its folder was excluded): its review stays on disk but is not loaded.
    table = tmp_path / "sessions" / "dt=2026-12-01"
    table.mkdir(parents=True)
    duckdb.sql("SELECT 'codex' AS agent, '00000000-0000-0000-0000-000000000001'::UUID AS session_id") \
        .write_parquet(str(table / "data_0.parquet"))
    (folder / "codex-00000000-0000-0000-0000-000000000001.json").write_text(json.dumps(
        {"key": "codex-00000000-0000-0000-0000-000000000001"}))
    assert [r["key"] for r in review.load(tmp_path)] == ["codex-00000000-0000-0000-0000-000000000001"]
    assert (folder / "codex-gone.json").is_file()
