"""Phase A3 step 1: timelines, digests, the sample and labels. Fake data only."""
from __future__ import annotations

import gzip
import json

import pytest
from test_derive import _assistant, _bash, _codex, _prompt, _result

from aif_insights import calibrate
from aif_insights.calibrate import check_labels, choose, digest, label_page, load_session
from aif_insights.normalize import parse_part
from aif_insights.signals import fold
from aif_insights.sources import CLAUDE, CODEX


def _tool(call_id, name, **inputs):
    return {"type": "tool_use", "id": call_id, "name": name, "input": inputs}


def _say(text):
    return {"type": "text", "text": text}


def _session_lines() -> list[str]:
    return [
        _prompt(0, "add a retry to the uploader " + "with backoff " * 40),
        _assistant(0, "m1", _say("I'll look at the uploader first."), second=5),
        _assistant(0, "m2", _tool("r1", "Read", file_path="src/uploader.py"), second=10),
        _result(0, "r1", "contents", second=11),
        _assistant(0, "m3", _tool("r2", "Read", file_path="src/client.py"), second=12),
        _result(0, "r2", "contents", second=13),
        _assistant(0, "m4", _tool("g1", "Grep", pattern="retry"), second=14),
        _result(0, "g1", "no matches", second=15),
        _assistant(1, "m5", _tool("e1", "Edit", file_path="src/uploader.py")),
        _result(1, "e1", "ok"),
        _assistant(2, "m6", _bash("t1", "pytest -q")),
        _result(2, "t1", "Exit code 1\nFAILED tests/test_up.py::test_retry\n=== 1 failed, 4 passed ===",
                error=True),
        _assistant(3, "m7", _bash("t2", "ls src")),
        _result(3, "t2", "uploader.py"),
        _assistant(3, "m8", _say("Should I also retry on timeouts?"), second=30),
        _prompt(4, "[Request interrupted by user]"),
        _prompt(5, "yes, and use the existing backoff helper"),
        _assistant(6, "m9", _bash("t3", "git commit -qm 'feat: retry'")),
        _result(6, "t3", "[main abc123] feat: retry"),
        _assistant(7, "m10", _say("Done: the uploader retries with backoff and the tests pass.")),
    ]


def _session():
    part = parse_part(CLAUDE, "s-1", "session", _session_lines(), timeline=True)
    return fold([("dev", part)])[0]


# --- the parser's timeline -------------------------------------------------------

def test_timeline_is_off_by_default_and_prompts_stay_short():
    part = parse_part(CLAUDE, "s-1", "session", _session_lines())
    assert part.timeline is None and len(part.humans[0].text) == 300


def test_timeline_records_messages_and_tool_targets_but_not_shell_commands():
    part = parse_part(CLAUDE, "s-1", "session", _session_lines(), timeline=True)
    tools = [(tool, text) for _ts, kind, tool, text in part.timeline if kind == "tool"]
    assert tools == [("Read", "src/uploader.py"), ("Read", "src/client.py"), ("Grep", "retry"),
                     ("Edit", "src/uploader.py")]
    says = [text for _ts, kind, _tool, text in part.timeline if kind == "say"]
    assert says[0] == "I'll look at the uploader first." and says[-1].startswith("Done:")
    assert len(part.humans[0].text) > 300  # longer prompts with a timeline


def test_codex_patch_targets_are_the_patched_files():
    patch = "*** Begin Patch\n*** Update File: src/a.py\n@@\n-x\n+y\n*** Add File: src/b.py\n+z\n*** End Patch"
    lines = [_codex("session_meta", 0, id="c-1", cwd="/w/acme"),
             _codex("response_item", 1, type="custom_tool_call", name="apply_patch", call_id="p1",
                    input=patch)]
    part = parse_part(CODEX, "c-1", "session", lines, timeline=True)
    assert [(tool, text) for _ts, _k, tool, text in part.timeline] == [("apply_patch", "src/a.py, src/b.py")]


# --- the digest ---------------------------------------------------------------------

def test_digest_shows_asks_edits_tests_interrupts_and_the_ending():
    text = digest(_session())
    assert text.startswith("SESSION claude-code")
    assert "PERSON: add a retry to the uploader" in text
    assert "[3] 10:00 (also: Read ×2, Grep)\n[4] 10:00 EDITED src/uploader.py" in text
    assert "TEST `pytest -q` → FAILED: FAILED tests/test_up.py::test_retry | === 1 failed, 4 passed ===" in text
    assert "INTERRUPTED by the person" in text
    assert "RAN `git commit -qm 'feat: retry'`" in text
    assert "(also: shell)" in text
    assert text.rstrip().endswith("FINAL AGENT MESSAGE: Done: the uploader retries with backoff and the tests pass.")
    numbered = [line for line in text.splitlines() if line.startswith("[")]
    assert numbered[0].startswith("[1] ") and numbered[-1].startswith(f"[{len(numbered)}] ")


def test_digest_is_deterministic():
    assert digest(_session()) == digest(_session())


def test_long_sessions_are_cut_in_the_middle_to_fit():
    lines = [f"10:{i % 60:02d} AGENT: step {i} " + "x" * 80 for i in range(2000)]
    kept = calibrate._fit(lines, 20_000)
    assert sum(len(x) + 7 for x in kept) <= 20_000
    assert kept[0].startswith("10:00 AGENT: step 0 ") and kept[-1].startswith("10:19 AGENT: step 1999 ")
    assert any("timeline lines omitted to fit" in x for x in kept)
    short = ["a", "b"]
    assert calibrate._fit(short, 1000) == short


# --- the sample ----------------------------------------------------------------------

def _rows():
    rows = []
    for agent, mode, count in (("claude-code", "headless", 120), ("claude-code", "interactive", 20),
                               ("codex", "interactive", 76), ("codex", "headless", 2)):
        rows += [{"agent": agent, "mode": mode, "session_id": f"{agent}-{mode}-{i}", "user": "dev",
                  "first_ts": f"2026-11-{1 + i % 28:02d}"} for i in range(count)]
    return rows


def test_sample_is_spread_over_groups_and_reproducible():
    picked = choose(_rows(), 30, seed=1)
    assert len(picked) == 30 and len({r["session_id"] for r in picked}) == 30
    groups = {(r["agent"], r["mode"]): 0 for r in _rows()}
    for r in picked:
        groups[(r["agent"], r["mode"])] += 1
    assert all(n >= 1 for n in groups.values())        # small groups are still seen
    assert groups[("claude-code", "headless")] < 120 * 30 / 218  # big ones less than their share
    assert choose(_rows(), 30, seed=1) == picked and choose(_rows(), 30, seed=2) != picked


def test_sample_never_asks_for_more_than_a_group_has():
    picked = choose([r for r in _rows() if r["mode"] == "headless" and r["agent"] == "codex"], 30, seed=1)
    assert len(picked) == 2


def _write_cache(cache, session_id="s-1"):
    key = f"raw/claude-code/dev/2026/11/20/{session_id}/session.{'a' * 16}.jsonl.gz"
    path = cache / key
    path.parent.mkdir(parents=True)
    path.write_bytes(gzip.compress("\n".join(_session_lines()).encode()))


def test_load_session_reads_the_cache(tmp_path):
    _write_cache(tmp_path)
    session = load_session(tmp_path, CLAUDE, "dev", "s-1")
    assert session.main is not None and session.main.timeline
    with pytest.raises(FileNotFoundError, match="aif-insights extract"):
        load_session(tmp_path, CLAUDE, "dev", "missing")


def test_sample_writes_digests_a_page_and_keeps_the_set(tmp_path, monkeypatch):
    cache, target = tmp_path / "cache", tmp_path / "calibration"
    _write_cache(cache)
    row = {"agent": CLAUDE, "user": "dev", "session_id": "s-1", "mode": "interactive", "kind": "agent",
           "project": "widgets", "first_ts": "2026-11-20", "wall_min": 7, "active_min": 6,
           "tool_calls": 9, "committed": True, "pushed": False, "pr_opened": False}
    monkeypatch.setattr(calibrate, "_session_rows", lambda out, user: [row])
    report = calibrate.sample("dev", 30, 1, cache=cache, target=target)
    assert report["sessions"] == 1 and (target / "digests" / "claude-code-s-1.txt").is_file()
    assert "git: committed" in (target / "digests" / "claude-code-s-1.txt").read_text()
    page = (target / "label.html").read_text()
    assert 'data-key="claude-code-s-1"' in page
    # A second run keeps the drawn set even if the table has changed.
    monkeypatch.setattr(calibrate, "_session_rows", lambda out, user: [])
    assert calibrate.sample("dev", 30, 1, cache=cache, target=target)["sessions"] == 1


# --- labels ---------------------------------------------------------------------------

def _label(**over):
    return {"task_kind": "feature", "outcome": "completed", "primary_struggle": "test_loop",
            "root_cause": "tooling", "corrections_justified": "some", "other_struggles": [], **over}


def test_label_checks():
    keys = ["claude-code-s-1", "codex-c-1"]
    ok = {"labels": {"claude-code-s-1": _label(),
                     "codex-c-1": _label(primary_struggle="none", root_cause="")}}
    assert check_labels(ok, keys) == []
    bad = {"labels": {"claude-code-s-1": _label(outcome="sort of", root_cause=""),
                      }}
    problems = check_labels(bad, keys)
    assert "claude-code-s-1: outcome is 'sort of'" in problems
    assert "claude-code-s-1: root_cause is ''" in problems
    assert "codex-c-1: not labelled" in problems
    assert check_labels({"nope": 1}, keys) == ["not a label export: no `labels` object"]
    wrong = {"labels": {"claude-code-s-1": _label(other_struggles=["typo"]),
                        "codex-c-1": _label()}}
    assert check_labels(wrong, keys) == ["claude-code-s-1: other_struggles must be a list of struggle categories"]


def test_store_labels_reports_progress(tmp_path):
    (tmp_path / "set.json").write_text(json.dumps({"sessions": [
        {"agent": CLAUDE, "session_id": "s-1"}, {"agent": CODEX, "session_id": "c-1"}]}))
    export = tmp_path / "export.json"
    export.write_text(json.dumps({"labels": {"claude-code-s-1": _label()}}))
    report = calibrate.store_labels(export, tmp_path)
    assert report["labelled"] == 1 and report["expected"] == 2
    assert report["problems"] == ["codex-c-1: not labelled"]
    assert json.loads((tmp_path / "labels-v0.json").read_text())["labels"]["claude-code-s-1"]["outcome"] == "completed"


def test_label_page_is_self_contained_and_escapes_digests():
    page = label_page([{"agent": CLAUDE, "session_id": "s-1", "mode": "interactive", "project": "widgets",
                        "digest": "PERSON: <script>alert(1)</script>"}])
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "<script>alert(1)" not in page
    assert "http://" not in page and "https://" not in page  # nothing loaded from the network
    for field in calibrate.LABEL_FIELDS:
        assert f'name="{field}"' in page


def test_only_agent_sessions_with_a_main_thread_and_something_to_judge_are_drawn(tmp_path):
    import duckdb

    table = tmp_path / "sessions" / "dt=2026-11-20"
    table.mkdir(parents=True)
    base = {"agent": CLAUDE, "mode": "interactive", "kind": "agent", "project": "widgets",
            "first_ts": "2026-11-20T10:00:00Z", "wall_min": 5.0, "active_min": 4.0, "tool_calls": 3,
            "prompts": 1, "committed": False, "pushed": False, "pr_opened": False, "has_main": True}
    rows = [{**base, "user": "dev", "session_id": "keep"},
            {**base, "user": "dev", "session_id": "batch", "kind": "batch"},
            {**base, "user": "dev", "session_id": "empty", "tool_calls": 0, "prompts": 0},
            {**base, "user": "dev", "session_id": "talk-only", "tool_calls": 0},
            {**base, "user": "dev", "session_id": "no-main", "has_main": False},
            {**base, "user": "other", "session_id": "someone-else"}]
    ndjson = tmp_path / "rows.jsonl"
    ndjson.write_text("".join(json.dumps(r) + "\n" for r in rows))
    duckdb.connect().execute(f"COPY (SELECT * FROM read_json_auto('{ndjson}')) "
                             f"TO '{table / 'part-0.parquet'}' (FORMAT parquet)")
    assert sorted(r["session_id"] for r in calibrate._session_rows(tmp_path, "dev")) == ["keep", "talk-only"]


# --- the short blind check ----------------------------------------------------------

_DIGEST = """SESSION codex · interactive · project widgets
time 2026-01-01T10:00:00Z → 2026-01-01T11:00:00Z

TIMELINE
[1] 10:00 PERSON: # Context from my IDE setup: ## My request for Codex: add a retry
[2] 10:01 (also: shell ×3)
[3] 10:05 AGENT: done, want backoff too? <b>
[4] 10:06 PERSON: yes please
[5] 10:09 AGENT: added backoff
FINAL AGENT MESSAGE: all done"""


def test_brief_keeps_the_persons_messages_what_they_answered_and_the_end():
    b = calibrate.brief(_DIGEST)
    assert b["head"].startswith("SESSION codex")
    assert [(t["text"], t["before"]) for t in b["turns"]] == [
        ("add a retry", None), ("yes please", "done, want backoff too? <b>")]
    assert b["final"] == "all done"


def test_make_check_draws_interactive_sessions_only(tmp_path):
    rows = [{"agent": a, "session_id": f"s-{a}-{m}-{i}", "mode": m, "project": "p", "first_ts": "2026-01-01",
             "active_min": 5, "tool_calls": 3} for a in (CLAUDE, CODEX) for m in ("interactive", "headless")
            for i in range(4)]
    (tmp_path / "digests").mkdir()
    for r in rows:
        (tmp_path / "digests" / f"{r['agent']}-{r['session_id']}.txt").write_text(_DIGEST)
    quiet = rows[0]  # interactive, yet no message from the person
    (tmp_path / "digests" / f"{quiet['agent']}-{quiet['session_id']}.txt").write_text(
        _DIGEST.replace("PERSON", "AGENT"))
    (tmp_path / "set.json").write_text(json.dumps({"sessions": rows}))
    report = calibrate.make_check(5, 7, tmp_path)
    assert report["without_person"] == 1
    check = json.loads((tmp_path / "check.json").read_text())
    assert report["sessions"] == 5 and len(check["sessions"]) == 5
    assert all("-interactive-" in k for k in check["sessions"])
    assert f"{quiet['agent']}-{quiet['session_id']}" not in check["sessions"]
    page = (tmp_path / "check.html").read_text()
    assert 'kind: "check"' in page and 'name="outcome"' in page and "task_kind" not in page
    assert "&lt;b&gt;" in page and "<b>" not in page.split("<script>")[0].split("</style>")[1]
    assert calibrate.make_check(5, 7, tmp_path)["sessions"] == 5
    assert json.loads((tmp_path / "check.json").read_text())["sessions"] == check["sessions"]


def test_check_export_needs_only_its_sessions_and_two_answers(tmp_path):
    (tmp_path / "set.json").write_text(json.dumps({"sessions": [
        {"agent": CLAUDE, "session_id": s} for s in ("a", "b", "c")]}))
    (tmp_path / "check.json").write_text(json.dumps({"sessions": [f"{CLAUDE}-a", f"{CLAUDE}-b"]}))
    export = tmp_path / "check-v0.json"
    export.write_text(json.dumps({"kind": "check", "labels": {
        f"{CLAUDE}-a": {"outcome": "completed", "primary_struggle": "none", "note": ""},
        f"{CLAUDE}-b": {"outcome": "partial", "primary_struggle": ""}}}))
    report = calibrate.store_labels(export, tmp_path)
    assert report["expected"] == 2 and report["problems"] == [f"{CLAUDE}-b: primary_struggle is ''"]


def test_a_later_round_draws_fresh_sessions_into_the_set_and_labels_add_up(tmp_path, monkeypatch):
    first = [{"agent": CODEX, "session_id": "old", "user": "u", "mode": "interactive", "first_ts": "2026-01-01"}]
    (tmp_path / "digests").mkdir()
    (tmp_path / "digests" / f"{CODEX}-old.txt").write_text(_DIGEST)
    (tmp_path / "set.json").write_text(json.dumps({"user": "u", "sessions": first}))
    (tmp_path / "check.json").write_text(json.dumps({"sessions": [f"{CODEX}-old"]}))
    archive = [{**first[0], "prompts": 2}] + [
        {"agent": CODEX, "session_id": f"new{i}", "user": "u", "mode": m, "prompts": p, "first_ts": "2026-02-01"}
        for i, (m, p) in enumerate([("interactive", 3), ("interactive", 1), ("headless", 1), ("interactive", 0)])]
    monkeypatch.setattr(calibrate, "_session_rows", lambda out, user: archive)
    monkeypatch.setattr(calibrate, "load_session", lambda cache, agent, user, sid: sid)
    monkeypatch.setattr(calibrate, "digest", lambda session, row: _DIGEST)
    report = calibrate.make_check(5, 1, tmp_path, round_=2)
    assert report["sessions"] == 2  # interactive, with prompts, not in the set already
    check = json.loads((tmp_path / "check-2.json").read_text())
    assert sorted(check["sessions"]) == [f"{CODEX}-new0", f"{CODEX}-new1"] and check["round"] == 2
    assert len(json.loads((tmp_path / "set.json").read_text())["sessions"]) == 3
    page = (tmp_path / "check-2.html").read_text()
    assert "round: 2" in page and "check-v0-2.json" in page and "aif-check-v0-2" in page
    assert calibrate.check_rounds(tmp_path) == {1: [f"{CODEX}-old"], 2: check["sessions"]}
    with pytest.raises(FileExistsError):
        calibrate.make_check(5, 1, tmp_path, round_=2)

    def export(round_, keys):
        path = tmp_path / f"export-{round_}.json"
        path.write_text(json.dumps({"kind": "check", "round": round_, "labels": {
            k: {"outcome": "completed", "primary_struggle": "none"} for k in keys}}))
        return path
    assert calibrate.store_labels(export(1, [f"{CODEX}-old"]), tmp_path)["problems"] == []
    assert calibrate.store_labels(export(2, check["sessions"]), tmp_path)["problems"] == []
    stored = json.loads((tmp_path / "labels-v0.json").read_text())["labels"]
    assert set(stored) == {f"{CODEX}-old", *check["sessions"]}


# --- long sessions, read in parts ---------------------------------------------------

def test_a_session_that_fits_is_one_digest_exactly_as_before():
    info = calibrate.read_in_parts(_session())
    assert info["parts"] == [] and info["digest"] == digest(_session())


def test_a_long_session_is_read_in_parts_with_every_line_kept_and_numbered_once():
    info = calibrate.read_in_parts(_session(), budget=1200)
    parts = info["parts"]
    assert len(parts) == 2
    assert "omitted" not in info["digest"]
    assert [f"[{n}]" for n in range(1, 12)] == [x.split(" ", 1)[0] for x in info["digest"].splitlines()
                                                if x.startswith("[")]
    own = []  # each part's own lines, the context lines from the part before left out
    for text in parts:
        body = text.split("---\n", 1)[-1] if "for context only" in text else text
        own += [x.split(" ", 1)[0] for x in body.splitlines() if x.startswith("[")]
    assert own == [f"[{n}]" for n in range(1, 12)]
    assert "TIMELINE PART 1 OF 2: lines 1-" in parts[0] and "of 11" in parts[0]
    assert "for context only" in parts[1] and parts[1].startswith("SESSION claude-code")
    assert "FINAL AGENT MESSAGE" not in parts[0] and "FINAL AGENT MESSAGE" in parts[1]
    assert info["opening"].startswith("SESSION") and "[1] " in info["opening"]
    assert info["closing"].rstrip().endswith("the tests pass.") and "[11] " in info["closing"]


def test_parts_grow_rather_than_pass_the_cap():
    assert len(calibrate.read_in_parts(_session(), budget=500, max_parts=2)["parts"]) <= 2
