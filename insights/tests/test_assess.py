"""Phase A3 step 2: the rubric batch and the comparison. A fake client only."""
from __future__ import annotations

import json
import re
from types import SimpleNamespace as NS

import pytest

from aif_insights import assess
from aif_insights.assess import agreement, format_report, from_answer, passes, report

KEYS = [f"claude-code-s-{i}" for i in range(10)]


def _set(tmp_path, keys=KEYS):
    (tmp_path / "digests").mkdir(parents=True, exist_ok=True)
    sessions = []
    for key in keys:
        agent, sid = key.split("-s-")[0], "s-" + key.split("-s-")[1]
        sessions.append({"agent": agent, "session_id": sid})
        (tmp_path / "digests" / f"{key}.txt").write_text(f"SESSION {key}\nTIMELINE\n[1] 10:00 PERSON: do x")
    (tmp_path / "set.json").write_text(json.dumps({"sessions": sessions}))


def _answer(outcome="completed", struggles=(("test_loop", "tooling"),), kind="feature"):
    return {"task": {"kind": kind, "summary": "s", "repo_area": "a"},
            "outcome": {"status": outcome, "evidence": "e"},
            "struggles": [{"category": c, "turn_range": [1, 2], "description": "d", "root_cause": r,
                           "fix_hint": "f"} for c, r in struggles],
            "human_corrections_justified": "n/a", "confidence": "high"}


def _label(outcome="completed", struggle="test_loop", kind="feature", others=()):
    return {"task_kind": kind, "outcome": outcome, "primary_struggle": struggle,
            "root_cause": "" if struggle == "none" else "tooling", "other_struggles": list(others),
            "corrections_justified": "n/a"}


# --- requests -----------------------------------------------------------------------------

def test_requests_carry_the_digest_schema_and_valid_ids(tmp_path):
    _set(tmp_path, ["claude-code-s-" + "x" * 36])
    reqs = assess.requests(tmp_path, list(assess.MODELS))
    assert len(reqs) == 3
    for r in reqs:
        assert re.fullmatch(r"[A-Za-z0-9_-]{1,64}", r["custom_id"])
        p = r["params"]
        assert p["output_config"]["format"]["schema"] is assess.SCHEMA
        assert p["thinking"] == {"type": "adaptive"} and "temperature" not in p
        assert "PERSON: do x" in p["messages"][0]["content"]
    assert {r["params"]["model"] for r in reqs} == set(assess.MODELS)


def test_schema_uses_the_rubric_vocabularies():
    props = assess.SCHEMA["properties"]
    assert props["outcome"]["properties"]["status"]["enum"] == ["completed", "partial", "abandoned", "failed"]
    assert "test_loop" in props["struggles"]["items"]["properties"]["category"]["enum"]


# --- running ---------------------------------------------------------------------------------

class FakeBatches:
    def __init__(self, answers):
        self.answers = answers  # custom_id -> answer dict, or None for an error
        self.created = None
        self.status = "in_progress"

    def create(self, requests):
        self.created = requests
        return NS(id="batch-1")

    def retrieve(self, batch_id):
        return NS(processing_status=self.status, request_counts=NS(processing=1))

    def results(self, batch_id):
        for custom_id, answer in self.answers.items():
            if answer is None:
                yield NS(custom_id=custom_id, result=NS(type="errored"))
                continue
            message = NS(content=[NS(type="thinking"), NS(type="text", text=json.dumps(answer))],
                         stop_reason="end_turn", usage=NS(input_tokens=1000, output_tokens=200))
            yield NS(custom_id=custom_id, result=NS(type="succeeded", message=message))


def test_run_submits_once_then_collects_results(tmp_path):
    _set(tmp_path, KEYS[:2])
    batches = FakeBatches({f"m0__{KEYS[0]}": _answer(), f"m0__{KEYS[1]}": None})
    client = NS(messages=NS(batches=batches))
    first = assess.run(tmp_path, client=client, models=["claude-haiku-5-5"])
    assert first == {"status": "in_progress", "batch_id": "batch-1"} and len(batches.created) == 2
    batches.created = None
    batches.status = "ended"
    second = assess.run(tmp_path, client=client)  # resumes the stored batch, no new submission
    assert batches.created is None
    assert second["answers"] == {"claude-haiku-5-5": 1}
    assert second["failed"] == [f"claude-haiku-5-5 {KEYS[1]}: errored"]
    stored = (tmp_path / "assessments" / f"rubric={assess.PROMPT_VERSION}" / "claude-haiku-5-5.jsonl").read_text().splitlines()
    assert json.loads(stored[0])["answer"]["outcome"]["status"] == "completed"


def test_api_key_prefers_the_environment_then_the_keychain():
    assert assess.api_key({"ANTHROPIC_API_KEY": "x"}, read=lambda *a, **k: "kc") is None
    assert assess.api_key({}, read=lambda account, service: f"{service}/{account}") == \
        "aif-insights-anthropic/api-key"


# --- comparing ---------------------------------------------------------------------------------

def test_from_answer_takes_the_first_struggle_as_primary():
    assert from_answer(_answer(struggles=(("env_setup", "tooling"), ("test_loop", "tooling")))) == \
        _label(struggle="env_setup", others=["test_loop"])
    assert from_answer(_answer(struggles=()))["primary_struggle"] == "none"


def test_agreement_and_the_bar():
    gold = {k: _label() for k in KEYS}
    model = {k: _label() for k in KEYS}
    model[KEYS[0]] = _label(outcome="partial")
    model[KEYS[1]] = _label(struggle="env_setup")
    gold[KEYS[2]] = _label(struggle="env_setup", others=["test_loop"])
    a = agreement(model, gold, KEYS)
    assert a == {"n": 10, "outcome": 0.9, "struggle": 0.8, "struggle_any": 0.9, "task_kind": 1.0}
    assert passes(a)
    assert not passes({**a, "outcome": 0.85}) and not passes({**a, "n": 0})


def _write_models(tmp_path, per_model):
    folder = tmp_path / "assessments" / f"rubric={assess.PROMPT_VERSION}"
    folder.mkdir(parents=True)
    for model, answers in per_model.items():
        (folder / f"{model}.jsonl").write_text("".join(
            json.dumps({"key": k, "answer": a, "stop_reason": "end_turn", "input_tokens": 10_000,
                        "output_tokens": 1_000}) + "\n" for k, a in answers.items()))


def _labels(tmp_path, human, reference, check):
    (tmp_path / "labels-v0.json").write_text(json.dumps({"labels": human}))
    (tmp_path / "reference").mkdir()
    for k, v in reference.items():
        (tmp_path / "reference" / f"{k}.json").write_text(json.dumps(v))
    (tmp_path / "check.json").write_text(json.dumps({"sessions": check}))


def test_reference_fills_in_only_after_passing_the_blind_check(tmp_path):
    _set(tmp_path)
    check = KEYS[:4]
    human = {k: _label() for k in check}
    reference = {k: _label() for k in KEYS}
    _labels(tmp_path, human, reference, check)
    good = {k: _answer() for k in KEYS}
    cheap_but_wrong = {k: _answer(outcome="failed") for k in KEYS}
    _write_models(tmp_path, {"claude-haiku-5-5": cheap_but_wrong, "claude-sonnet-5-5": good})
    r = report(tmp_path)
    assert r["check"]["reference_used"] and r["gold"] == 10
    assert not r["models"]["claude-haiku-5-5"]["passes"]
    assert r["models"]["claude-sonnet-5-5"]["passes"] and r["recommended"] == "claude-sonnet-5-5"
    assert r["models"]["claude-sonnet-5-5"]["batch_cost_usd"] == pytest.approx(10 * (10_000 * 2 + 1_000 * 10) / 1e6 / 2)
    text = format_report(r)
    assert "Reference labels stand in" in text and "Recommended: claude-sonnet-5-5" in text
    assert "claude-haiku-5-5 disagrees on 10 sessions" in text


def test_reference_is_dropped_when_it_disagrees_with_the_person(tmp_path):
    _set(tmp_path)
    check = KEYS[:4]
    human = {k: _label(outcome="partial") for k in check}
    _labels(tmp_path, human, {k: _label() for k in KEYS}, check)
    r = report(tmp_path)
    assert not r["check"]["reference_used"] and r["gold"] == 4
    assert r["check"]["agreement"]["outcome"] == 0.0
    assert "NOT used" in format_report(r) and "No model answers yet" in format_report(r)


def test_reference_is_not_used_until_every_check_session_is_labelled(tmp_path):
    _set(tmp_path)
    check = KEYS[:4]
    _labels(tmp_path, {k: _label() for k in check[:3]}, {k: _label() for k in KEYS}, check)
    assert not report(tmp_path)["check"]["reference_used"]


def test_claude_code_route_is_resumable_and_reports_failures(tmp_path):
    _set(tmp_path, KEYS[:2])
    calls = []

    def call(model, digest):
        calls.append((model, digest.split("\n")[0]))
        if model == "claude-opus-5-5" and KEYS[1] in digest:
            raise RuntimeError("usage limit")
        return {"answer": _answer(), "stop_reason": "end_turn", "input_tokens": 5, "output_tokens": 2,
                "list_cost_usd": 0.01, "via": "claude-code"}

    first = assess.run_claude_code(tmp_path, call=call, workers=2)
    assert len(calls) == 6 and first["answers"] == {m: (1 if m == "claude-opus-5-5" else 2) for m in assess.MODELS}
    assert first["failed"] == [f"claude-opus-5-5 {KEYS[1]}: RuntimeError: usage limit"]
    calls.clear()
    assess.run_claude_code(tmp_path, call=call)
    assert calls == [("claude-opus-5-5", f"SESSION {KEYS[1]}")]  # only the missing answer is retried
    r = report(tmp_path)
    assert r["models"]["claude-haiku-5-5"]["via"] == "claude-code"


def test_claude_code_call_reads_the_structured_answer():
    def runner(argv, **kwargs):
        assert argv[:4] == ["claude", "-p", "--model", "claude-haiku-5-5"]
        assert argv[argv.index("--tools") + 1] == "" and "--no-session-persistence" in argv
        # nothing of the user's setup may reach the model
        assert "--strict-mcp-config" in argv and "--disable-slash-commands" in argv
        assert argv[argv.index("--setting-sources") + 1] == ""
        assert kwargs["input"].startswith("Digest:")
        # the review's calls keep no transcript: their telemetry is labelled so
        # the archive reconciliation leaves them out
        assert kwargs["env"]["OTEL_RESOURCE_ATTRIBUTES"].endswith("aif.purpose=review")
        out = {"is_error": False, "structured_output": _answer(), "stop_reason": "end_turn",
               "total_cost_usd": 0.02, "modelUsage": {"claude-haiku-5-5": {
                   "inputTokens": 10, "cacheReadInputTokens": 5, "outputTokens": 3}}}
        return NS(returncode=0, stdout=json.dumps(out), stderr="")

    row = assess._claude_code_call("claude-haiku-5-5", "SESSION x", runner=runner)
    assert row["answer"]["outcome"]["status"] == "completed" and row["input_tokens"] == 15
    with pytest.raises(RuntimeError, match="exited 1"):
        assess._claude_code_call("m", "d", runner=lambda argv, **k: NS(returncode=1, stdout="", stderr="boom"))
    with pytest.raises(RuntimeError, match="no structured answer"):
        assess._claude_code_call("m", "d", runner=lambda argv, **k: NS(
            returncode=0, stdout=json.dumps({"is_error": True, "subtype": "error"}), stderr=""))


def test_short_check_labels_count_on_their_two_fields_and_modes_are_reported(tmp_path):
    _set(tmp_path)
    meta = json.loads((tmp_path / "set.json").read_text())
    for i, s in enumerate(meta["sessions"]):
        s["mode"] = "interactive" if i < 4 else "headless"
    (tmp_path / "set.json").write_text(json.dumps(meta))
    check = KEYS[:4]
    human = {k: {"outcome": "completed", "primary_struggle": "test_loop"} for k in check}
    _labels(tmp_path, human, {k: _label() for k in KEYS}, check)
    _write_models(tmp_path, {"claude-haiku-5-5": {k: _answer() for k in KEYS}})
    r = report(tmp_path)
    assert r["check"]["reference_used"] and r["check"]["agreement"]["task_kind"] is None
    m = r["models"]["claude-haiku-5-5"]
    assert m["passes"] and m["task_kind"] == 1.0  # task kind comes from the reference labels
    assert m["by_mode"]["interactive"]["n"] == 4 and m["by_mode"]["headless"]["n"] == 6
    assert "headless sessions are compared against reference labels only" in format_report(r)


def test_report_scores_each_check_round_and_reads_older_rubric_versions(tmp_path):
    _set(tmp_path)
    _labels(tmp_path, {k: _label() for k in KEYS[:4]}, {}, KEYS[:2])
    (tmp_path / "check-2.json").write_text(json.dumps({"sessions": KEYS[2:4]}))
    answers = {k: _answer() for k in KEYS}
    answers[KEYS[2]] = _answer(outcome="failed")
    _write_models(tmp_path, {"claude-haiku-5-5": answers})
    m = report(tmp_path)["models"]["claude-haiku-5-5"]
    assert m["by_round"][1]["outcome"] == 1.0 and m["by_round"][2]["outcome"] == 0.5
    assert "round 2 50%" in format_report(report(tmp_path))
    assert report(tmp_path, rubric="v0")["models"] == {}


def test_the_review_label_is_added_to_existing_resource_attributes():
    assert assess.review_env({})["OTEL_RESOURCE_ATTRIBUTES"] == "aif.purpose=review"
    env = assess.review_env({"OTEL_RESOURCE_ATTRIBUTES": "team=x,", "HOME": "/h"})
    assert env["OTEL_RESOURCE_ATTRIBUTES"] == "team=x,aif.purpose=review" and env["HOME"] == "/h"
