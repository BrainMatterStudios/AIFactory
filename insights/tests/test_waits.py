"""Wait for a person: time from the agent's last own activity to each wake-up."""
from __future__ import annotations

from test_derive import _assistant, _codex, _j, _prompt, _result, _ts

from aif_insights.normalize import parse_part
from aif_insights.signals import extract, fold
from aif_insights.sources import CLAUDE, CODEX


def _say(text):
    return {"type": "text", "text": text}


def _lines(entrypoint="cli"):
    lines = [
        _prompt(0, "add a retry"),
        _assistant(1, "m1", _say("Which backoff should I use?")),
        # A system record in between must not hide the wait.
        _j(type="system", subtype="away_summary", timestamp=_ts(20), content="recap"),
        _prompt(31, "the existing helper"),                   # waited 30 min: counted
        _assistant(32, "m2", {"type": "tool_use", "id": "q1", "name": "AskUserQuestion",
                               "input": {"questions": []}}),
        _result(50, "q1", "answered", second=0),             # answered after 18 min: counted
        _assistant(51, "m3", _say("Done.")),
        _prompt(55, "thanks"),                                # 4 min: reading, not waiting
    ]
    return [x.replace('"entrypoint": "cli"', f'"entrypoint": "{entrypoint}"') for x in lines]


def _row(lines, agent=CLAUDE):
    [session] = fold([("u", parse_part(agent, "s-1", "session", lines))])
    return extract(session)


def test_waits_count_from_the_agents_last_activity_between_10_minutes_and_8_hours():
    row = _row(_lines())
    assert row["waits"] == 2 and row["wait_min"] == 48.0 and row["answer_wait_min"] == 18.0


def test_headless_sessions_wait_for_no_one():
    row = _row(_lines("sdk-cli"))
    assert row["waits"] == 0 and row["wait_min"] == 0.0


def test_a_codex_prompt_after_a_long_pause_is_a_wait():
    lines = [
        _codex("session_meta", 0, id="c-1", cwd="/w/shop", originator="Codex Desktop"),
        _codex("response_item", 0, type="message", role="user",
               content=[{"type": "input_text", "text": "fix the build"}]),
        _codex("response_item", 2, type="message", role="assistant",
               content=[{"type": "output_text", "text": "Fixed."}]),
        _codex("response_item", 40, type="message", role="user",
               content=[{"type": "input_text", "text": "now the docs"}]),
    ]
    row = _row(lines, CODEX)
    assert row["waits"] == 1 and row["wait_min"] == 38.0
