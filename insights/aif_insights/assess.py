"""Phase A3, step 2: run the rubric on the calibration set and compare.

    aif-insights calibrate run [--wait]   send the digests to the candidate models (one batch)
    aif-insights calibrate run --via claude-code   the same through Claude Code (a subscription)
    aif-insights calibrate report         agreement with the labels, per model

The rubric (REVIEW §4.2) goes to each candidate model through the Message
Batches API (half price) with a JSON schema, so every answer is valid JSON
with the rubric's closed vocabularies. Each model sees only the digest.

The comparison needs a reference ("gold") label per session:

* labels a person made on the labelling page win;
* reference labels (made with more evidence than the digest, in
  `reference/`) fill the rest, but only if they agreed with the person on the
  blind-check sessions (`check.json`) at the same bar the models must meet;
* otherwise only the person's labels count.

The bar (REVIEW §4.3): at least 90% agreement on outcome and 75% on the primary
struggle category. The cheapest model that clears it is recommended.

The API key comes from the environment (`ANTHROPIC_API_KEY`, or an `ant auth
login` profile), else the login Keychain (service `aif-insights-anthropic`).

`--via claude-code` sends the same system prompt, digest and schema through
`claude -p` instead (no tools, the rubric as the whole system prompt), which
runs on a Claude subscription and needs no API key. It is slower (one call at
a time, a few in parallel) and resumable: answers already stored are skipped.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from aif_insights import keychain
from aif_insights.calibrate import (
    CORRECTIONS,
    DEFAULT_DIR,
    OUTCOMES,
    ROOT_CAUSES,
    RUBRIC_VERSION,
    STRUGGLES,
    TASK_KINDS,
    check_rounds,
)

KEYCHAIN_SERVICE = "aif-insights-anthropic"
#: Candidates, cheapest first, with list prices per million tokens (input,
#: output). Batches are billed at half of these.
MODELS = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
}
EFFORT = "medium"
#: The rubric prompt's version. Answers are stored per version
#: (`assessments/rubric=<version>/`), so versions can be compared. v1, after the
#: first blind check: a struggle must have cost real time, and outcomes are
#: judged by the person's goal, not by the agent's last message. v2 adds the
#: model's reasoning and the timeline lines behind each judgement.
PROMPT_VERSION = "v2"
#: The rubric is judged by consistency, not by a person's labels: the 20-session
#: blind check (2026-11-28) found people judge how a session felt, which the
#: transcript does not show (best model 70% outcome, 50% struggle), while Sonnet
#: and Opus agreed with each other on 90% of outcomes and 70% of primary
#: struggles (rubric v1, 40 sessions). A rubric change that agrees less is flagged.
CONSISTENCY_PAIR = ("claude-sonnet-5-5", "claude-opus-5-5")
CONSISTENCY_BASELINE = {"outcome": 0.90, "struggle": 0.70}
#: The model that assesses every session (see `review`).
DEFAULT_MODEL = "claude-sonnet-5-5"
OUTCOME_BAR, STRUGGLE_BAR = 0.90, 0.75

SCHEMA = {
    "type": "object",
    "properties": {
        "task": {"type": "object", "properties": {
            "kind": {"type": "string", "enum": TASK_KINDS},
            "summary": {"type": "string"},
            "repo_area": {"type": "string"}},
            "required": ["kind", "summary", "repo_area"], "additionalProperties": False},
        "reasoning": {"type": "string"},
        "outcome": {"type": "object", "properties": {
            "status": {"type": "string", "enum": OUTCOMES},
            "evidence": {"type": "string"},
            "evidence_lines": {"type": "array", "items": {"type": "integer"}}},
            "required": ["status", "evidence", "evidence_lines"], "additionalProperties": False},
        "struggles": {"type": "array", "items": {"type": "object", "properties": {
            "category": {"type": "string", "enum": STRUGGLES},
            "turn_range": {"type": "array", "items": {"type": "integer"}},
            "description": {"type": "string"},
            "why_costly": {"type": "string"},
            "evidence_lines": {"type": "array", "items": {"type": "integer"}},
            "root_cause": {"type": "string", "enum": ROOT_CAUSES},
            "fix_hint": {"type": "string"}},
            "required": ["category", "turn_range", "description", "why_costly", "evidence_lines",
                         "root_cause", "fix_hint"],
            "additionalProperties": False}},
        "human_corrections_justified": {"type": "string", "enum": CORRECTIONS},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
    },
    "required": ["task", "reasoning", "outcome", "struggles", "human_corrections_justified", "confidence"],
    "additionalProperties": False,
}

SYSTEM = f"""You assess one AI coding-agent session from its digest: a compact timeline of what the
person asked (PERSON), what the agent said (AGENT), files it edited, failed commands, test runs,
interruptions, git and PR steps, and its final message. Numbers in [brackets] are timeline lines.
Judge only from the digest. Answer with the JSON the schema asks for. A person will read your
answer to understand the session without reading the digest, so explain, and point to lines.

reasoning: think it through first, in at most 150 words of plain prose: what the person wanted,
what the agent did, where time went, and why the outcome and struggles below follow from it.
Cite timeline lines as [12]. Say what the digest cannot show when it matters (for example, that
the person's satisfaction after the last message is unknown).

task.kind: the main thing asked - the request that drove most of the work. If the session has
several unrelated tasks, judge the one that took the most effort. One of: {", ".join(TASK_KINDS)}.

outcome.status, judged from the person's side at the end of the session, against the goal of
their main request (not against their last small message, and not by the agent saying "done"):
- completed: the person got what they asked for and moved on or accepted it
- partial: a useful part of it was delivered and kept, and the rest is still open
- abandoned: the person did not get what they wanted and stopped. Signs: their last messages say
  the result is not good enough or ask for it again; they switch to asking how to do it
  themselves; the session ends with the main goal stated as still outstanding after long effort;
  or a headless run ended without doing it
- failed: the agent could not do it (blocked, or errors it could not get past)
outcome.evidence: one or two sentences citing lines. outcome.evidence_lines: those line numbers.

struggles: only what cost real time - several minutes of repeated attempts, a detour that had to
be undone, or something that changed the outcome - most costly FIRST (the first is the primary
struggle). A single failed command, a quick retry, a permission prompt answered at once, a
missing tool the agent worked around, or a small mistake it fixed by itself is NOT a struggle.
Most sessions that reached their goal had no struggle: an empty list is the normal answer for a
session that went reasonably well. Categories:
- env_setup: installing, versions, environment not ready
- tool_misuse: used a tool wrongly (bad edits, wrong flags)
- test_loop: ran the same failing tests again and again
- spec_ambiguity: the request was unclear or under-specified
- wrong_approach: went down a path that had to be undone
- context_loss: forgot earlier facts, often after compaction
- missing_knowledge: did not know the repo, API or domain
- flaky_ci: CI or tests failing for unrelated reasons
- permission_friction: blocked by permissions or approvals
- scope_creep: did more than was asked
- model_error: plain mistake or hallucination
- other: anything else
For each: turn_range [first line, last line], a description of at most 40 words, why_costly (one
sentence: what it cost - repeated attempts, time, a changed outcome), evidence_lines (the line
numbers that show it), and root_cause,
the thing the factory could change: repo_docs (CLAUDE.md / AGENTS.md), agent_config (settings,
hooks, skills), tooling, task_spec, model_capability, external, unknown. fix_hint: the cheapest
change to the factory or repository that would have prevented it.

human_corrections_justified: were the person's corrections and interruptions needed? all, some,
none, or n/a when there were none (always n/a for headless runs with no person).
confidence: low, medium or high."""

# --- long sessions: notes on each part, then one judgement -------------------------

#: What a reader of one part of a long session writes down for the final judgement.
NOTES_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "struggles": {"type": "array", "items": {"type": "object", "properties": {
            "category": {"type": "string", "enum": STRUGGLES},
            "line_range": {"type": "array", "items": {"type": "integer"}},
            "description": {"type": "string"},
            "why_costly": {"type": "string"},
            "evidence_lines": {"type": "array", "items": {"type": "integer"}},
            "root_cause": {"type": "string", "enum": ROOT_CAUSES}},
            "required": ["category", "line_range", "description", "why_costly", "evidence_lines", "root_cause"],
            "additionalProperties": False}},
    },
    "required": ["summary", "struggles"],
    "additionalProperties": False,
}

NOTES_SYSTEM = f"""You read ONE PART of a long AI coding-agent session's digest: a compact timeline of what
the person asked (PERSON), what the agent said (AGENT), files it edited, failed commands, test
runs, interruptions, git and PR steps. Numbers in [brackets] are timeline lines, numbered across
the whole session. Another reader will judge the whole session from your notes on every part, so
note what happened here, and point to lines. Judge only from this part. Answer with the JSON the
schema asks for.

summary: at most 120 words of plain prose: what the person asked or changed in this part, what
the agent did, what got done or was left open by the end of the part, and where time went.
Cite lines as [812].

struggles: only what cost real time in this part - several minutes of repeated attempts, a
detour that had to be undone, or something that changed the outcome - most costly first. A
single failed command, a quick retry, a permission prompt answered at once or a small mistake
the agent fixed by itself is NOT a struggle; an empty list is normal. Categories: {", ".join(STRUGGLES)}.
For each: line_range [first line, last line], a description of at most 40 words, why_costly (one
sentence), evidence_lines, and root_cause: {", ".join(ROOT_CAUSES)}."""


#: How the final judgement of a session read in parts is made. p2 (2026-11-28):
#: at most LONG_STRUGGLES struggles, ranked by the time each took, after a
#: check found Sonnet and Opus agreed on a long session's main struggle only
#: 3 times in 10, read whole or in parts alike.
#: p3: Opus makes the final judgement, whoever wrote the notes. On 10 long
#: sessions (2026-11-28) Opus judging from Sonnet's notes kept the outcome it
#: gave the whole digest 9 times in 10, while Sonnet as judge changed it more
#: often. The consistency check of this path has Opus write the notes too, so
#: it measures how much the verdict depends on who wrote them.
PARTS_JUDGE = "p3"
LONG_STRUGGLES = 3
LONG_JUDGE = "claude-opus-5-5"


def long_judge(model: str) -> str:
    """Who makes the final judgement of a session read in parts by `model`."""
    return LONG_JUDGE


def _minutes(clock: dict[int, str], first: int, last: int) -> str:
    """'10:02-10:40, about 38 min' from the lines' clock times, or ''."""
    a, b = clock.get(first), clock.get(last)
    if not a or not b:
        return ""
    span = (int(b[:2]) * 60 + int(b[3:])) - (int(a[:2]) * 60 + int(a[3:]))
    return f"{a}-{b}, about {span % 1440} min"  # a span past midnight wraps


def judge_input(opening: str, notes: list[dict], closing: str, clock: dict[int, str] | None = None) -> str:
    """The final judgement's input for a session read in parts: the opening
    lines, the notes on every part (each struggle with its clock times from
    `clock`, line number to HH:MM), and the closing lines. The rubric (SYSTEM)
    is unchanged, so answers stay comparable with whole-digest ones."""
    clock = clock or {}
    blocks = []
    for n, note in enumerate(notes, 1):
        lines = [f"PART {n} OF {len(notes)} ({note.get('lines', '')}): {note['summary']}"]
        for s in note.get("struggles") or []:
            first, last = (s["line_range"][0], s["line_range"][-1]) if s["line_range"] else (None, None)
            when = _minutes(clock, first, last) if first else ""
            lines.append(f"  struggle {s['category']} [{first or '?'}-{last or '?'}]"
                         f"{f' ({when})' if when else ''}: {s['description']} "
                         f"Cost: {s['why_costly']} Lines: {', '.join(f'[{x}]' for x in s['evidence_lines'])}. "
                         f"Root cause: {s['root_cause']}.")
        blocks.append("\n".join(lines))
    return "\n\n".join([
        "This session is too long to show whole. It was read in parts: below are its opening lines, "
        "notes on each part written by a reader of that part, and its closing lines. Treat the notes "
        "as the evidence for the middle of the session, and cite their line numbers.",
        f"A long session has many small struggles. List at most {LONG_STRUGGLES}: the ones that cost the "
        "most time, judged by the clock times and repeated attempts in the notes (a struggle that recurs "
        "in several parts counts once, with its total cost), most costly first. Leave the rest out.",
        "Digest:", opening, "NOTES ON EACH PART", *blocks, closing])


# --- running -----------------------------------------------------------------------

def api_key(environ=os.environ, read=keychain.read) -> str | None:
    """None lets the SDK find credentials itself (environment or a CLI login)."""
    if environ.get("ANTHROPIC_API_KEY") or environ.get("ANTHROPIC_AUTH_TOKEN"):
        return None
    return read("api-key", service=KEYCHAIN_SERVICE)


def requests(target: Path, models: list[str]) -> list[dict]:
    """One request per (model, session). custom_id: `<model index>__<session key>`."""
    meta = json.loads((target / "set.json").read_text(encoding="utf-8"))
    out = []
    for s in meta["sessions"]:
        key = f"{s['agent']}-{s['session_id']}"
        digest = (target / "digests" / f"{key}.txt").read_text(encoding="utf-8")
        for i, model in enumerate(models):
            out.append({"custom_id": f"m{i}__{key}", "params": {
                "model": model, "max_tokens": 16000,
                "thinking": {"type": "adaptive"},
                "output_config": {"effort": EFFORT, "format": {"type": "json_schema", "schema": SCHEMA}},
                "system": SYSTEM,
                "messages": [{"role": "user", "content": f"Digest:\n\n{digest}"}],
            }})
    return out


def _state_file(target: Path) -> Path:
    return target / "assessments" / f"rubric={PROMPT_VERSION}" / "batch.json"


def run(target: Path = DEFAULT_DIR, *, client=None, wait: bool = False, poll: float = 60,
        progress: Callable[[str], None] | None = None, models: list[str] | None = None) -> dict:
    """Submit the batch once, then (now or on a later call) collect results.
    Results are written per model to `assessments/rubric=<PROMPT_VERSION>/<model>.jsonl`."""
    target = target.expanduser()
    models = models or list(MODELS)
    state_file = _state_file(target)
    state = json.loads(state_file.read_text()) if state_file.is_file() else None
    if client is None:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key())
    if state is None:
        batch = client.messages.batches.create(requests=requests(target, models))
        state = {"batch_id": batch.id, "models": models, "effort": EFFORT,
                 "submitted": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text(json.dumps(state, indent=1))
        if progress:
            progress(f"submitted batch {batch.id}: {len(models)} models")
    while True:
        batch = client.messages.batches.retrieve(state["batch_id"])
        if batch.processing_status == "ended" or not wait:
            break
        if progress:
            progress(f"batch {batch.processing_status}: {batch.request_counts.processing} still processing")
        time.sleep(poll)
    if batch.processing_status != "ended":
        return {"status": batch.processing_status, "batch_id": state["batch_id"]}
    rows: dict[str, list[dict]] = {m: [] for m in state["models"]}
    failed = []
    for result in client.messages.batches.results(state["batch_id"]):
        index, key = result.custom_id.split("__", 1)
        model = state["models"][int(index[1:])]
        if result.result.type != "succeeded":
            failed.append(f"{model} {key}: {result.result.type}")
            continue
        message = result.result.message
        text = next((b.text for b in message.content if b.type == "text"), "")
        try:
            answer = json.loads(text)
        except json.JSONDecodeError:
            failed.append(f"{model} {key}: not JSON (stop reason {message.stop_reason})")
            continue
        rows[model].append({"key": key, "answer": answer, "stop_reason": message.stop_reason,
                            "input_tokens": message.usage.input_tokens,
                            "output_tokens": message.usage.output_tokens})
    for model, items in rows.items():
        path = state_file.parent / f"{model}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in sorted(items, key=lambda r: r["key"])))
    return {"status": "ended", "batch_id": state["batch_id"],
            "answers": {m: len(v) for m, v in rows.items()}, "failed": failed}


def claude_code_argv(model: str, system: str = SYSTEM, schema: dict = SCHEMA) -> list[str]:
    """`claude -p` that sends only the rubric and the digest. Without the last
    three switches Claude Code adds the user's MCP tool definitions, skills,
    settings, plugins and CLAUDE.md: about 100K tokens a call, measured on
    2026-11-27, which the model would also read."""
    return ["claude", "-p", "--model", model, "--system-prompt", system, "--tools", "",
            "--json-schema", json.dumps(schema), "--effort", EFFORT, "--output-format", "json",
            "--no-session-persistence", "--strict-mcp-config", "--disable-slash-commands",
            "--setting-sources", ""]


#: Telemetry label on the review's own `claude -p` calls. They keep no transcript
#: (`--no-session-persistence`), so the archive reconciliation leaves them out.
PURPOSE_ATTRIBUTE = "aif.purpose=review"


def review_env(env=None) -> dict[str, str]:
    """The environment for a review call: the caller's, with the review label
    added to any OpenTelemetry resource attributes it already sets."""
    env = dict(os.environ if env is None else env)
    current = env.get("OTEL_RESOURCE_ATTRIBUTES", "").strip().strip(",")
    env["OTEL_RESOURCE_ATTRIBUTES"] = f"{current},{PURPOSE_ATTRIBUTE}" if current else PURPOSE_ATTRIBUTE
    return env


def _claude_code_call(model: str, digest: str, runner=subprocess.run, *, system: str = SYSTEM,
                      schema: dict = SCHEMA, raw: bool = False) -> dict:
    """One answer through `claude -p`: the rubric on a digest by default, or
    `system` and `schema` on `digest` as given when `raw`. Raises on any failure."""
    proc = runner(claude_code_argv(model, system, schema), input=digest if raw else f"Digest:\n\n{digest}",
                  capture_output=True, text=True, timeout=900, env=review_env())
    if proc.returncode != 0:
        raise RuntimeError(f"claude exited {proc.returncode}: {(proc.stderr or proc.stdout)[-300:]}")
    out = json.loads(proc.stdout)
    if out.get("is_error") or not isinstance(out.get("structured_output"), dict):
        raise RuntimeError(f"no structured answer ({out.get('subtype')}, stop {out.get('stop_reason')})")
    usage = (out.get("modelUsage") or {}).get(model) or {}
    return {"answer": out["structured_output"], "stop_reason": out.get("stop_reason"),
            "input_tokens": int(usage.get("inputTokens") or 0) + int(usage.get("cacheReadInputTokens") or 0)
            + int(usage.get("cacheCreationInputTokens") or 0),
            "output_tokens": int(usage.get("outputTokens") or 0),
            "list_cost_usd": out.get("total_cost_usd"), "via": "claude-code"}


def run_claude_code(target: Path = DEFAULT_DIR, *, models: list[str] | None = None, workers: int = 3,
                    call=_claude_code_call, progress: Callable[[str], None] | None = None) -> dict:
    """Ask each model about each digest through Claude Code, skipping answers
    already stored. Results go where the batch route puts them."""
    target = target.expanduser()
    models = models or list(MODELS)
    folder = _state_file(target).parent
    folder.mkdir(parents=True, exist_ok=True)
    meta = json.loads((target / "set.json").read_text(encoding="utf-8"))
    keys = [f"{s['agent']}-{s['session_id']}" for s in meta["sessions"]]
    stored: dict[str, dict[str, dict]] = {}
    for model in models:
        path = folder / f"{model}.jsonl"
        rows = [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.is_file() else []
        stored[model] = {r["key"]: r for r in rows}
    todo = [(m, k) for m in models for k in keys if k not in stored[m]]
    failed: list[str] = []

    def one(job: tuple[str, str]) -> tuple[str, str, dict | None, str | None]:
        model, key = job
        digest = (target / "digests" / f"{key}.txt").read_text(encoding="utf-8")
        try:
            return model, key, call(model, digest), None
        except Exception as exc:  # report and continue; a rerun retries it
            return model, key, None, f"{type(exc).__name__}: {exc}"

    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for model, key, row, error in pool.map(one, todo):
            done += 1
            if error:
                failed.append(f"{model} {key}: {error}")
            else:
                stored[model][key] = {"key": key, **row}
                path = folder / f"{model}.jsonl"
                path.write_text("".join(json.dumps(r) + "\n" for _, r in sorted(stored[model].items())))
            if progress:
                progress(f"{done}/{len(todo)} {model} {key}: {'failed' if error else 'ok'}")
    return {"status": "ended", "batch_id": None,
            "answers": {m: len(v) for m, v in stored.items()}, "failed": failed}


# --- comparing ------------------------------------------------------------------------

def from_answer(answer: dict) -> dict:
    """A model's rubric answer in the label shape."""
    struggles = answer.get("struggles") or []
    return {"task_kind": answer["task"]["kind"], "outcome": answer["outcome"]["status"],
            "primary_struggle": struggles[0]["category"] if struggles else "none",
            "root_cause": struggles[0]["root_cause"] if struggles else "",
            "other_struggles": [s["category"] for s in struggles[1:]],
            "corrections_justified": answer["human_corrections_justified"]}


def agreement(a: dict[str, dict], b: dict[str, dict], keys: list[str]) -> dict:
    """Share of `keys` where labels a and b agree, per field. `struggle_any`
    also counts a's primary struggle appearing anywhere in b's list. A field
    only counts where both labels have it (the short check asks two)."""
    keys = [k for k in keys if k in a and k in b]

    def share(field: str, test) -> float | None:
        both = [k for k in keys if field in a[k] and field in b[k]]
        return round(sum(1 for k in both if test(a[k], b[k])) / len(both), 3) if both else None

    return {"n": len(keys),
            "outcome": share("outcome", lambda x, y: x["outcome"] == y["outcome"]),
            "struggle": share("primary_struggle", lambda x, y: x["primary_struggle"] == y["primary_struggle"]),
            "struggle_any": share("primary_struggle", lambda x, y: x["primary_struggle"] == y["primary_struggle"]
                                  or x["primary_struggle"] in [*y.get("other_struggles", []), y["primary_struggle"]]),
            "task_kind": share("task_kind", lambda x, y: x["task_kind"] == y["task_kind"])}


def consistency(target: Path = DEFAULT_DIR, rubric: str = PROMPT_VERSION,
                pair: tuple[str, str] = CONSISTENCY_PAIR) -> dict:
    """How often the two models of `pair` agree on the calibration set, for a
    rubric version, against the baseline. Needs both models' answers."""
    folder = target.expanduser() / "assessments" / f"rubric={rubric}"
    answers = []
    for model in pair:
        path = folder / f"{model}.jsonl"
        rows = [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.is_file() else []
        answers.append({r["key"]: from_answer(r["answer"]) for r in rows})
    keys = sorted(set(answers[0]) & set(answers[1]))
    result = agreement(answers[0], answers[1], keys)
    below = [f for f, bar in CONSISTENCY_BASELINE.items() if result["n"] and (result[f] or 0) < bar]
    return {"rubric": rubric, "pair": list(pair), **result, "baseline": CONSISTENCY_BASELINE,
            "below_baseline": below, "ok": bool(result["n"]) and not below}


def format_consistency(c: dict) -> str:
    if not c["n"]:
        return (f"Rubric {c['rubric']}: no sessions answered by both {c['pair'][0]} and {c['pair'][1]}: "
                f"run `aif-insights calibrate run --via claude-code --models {' '.join(c['pair'])}`.")
    who = (f"Opus judging from {c['pair'][0]}'s notes and from {c['pair'][1]}'s notes agrees"
           if c.get("long_only") else f"{c['pair'][0]} and {c['pair'][1]} agree")
    head = (f"Rubric {c['rubric']}: {who} on {c['n']} sessions: "
            f"outcome {_pct(c['outcome'])} (baseline {_pct(c['baseline']['outcome'])}), primary struggle "
            f"{_pct(c['struggle'])} (baseline {_pct(c['baseline']['struggle'])}).")
    return head + ("\nConsistent: at or above the baseline." if c["ok"] else
                   f"\nBELOW the baseline on {', '.join(c['below_baseline'])}: look at the change before using it.")


def passes(result: dict) -> bool:
    return (bool(result["n"]) and (result["outcome"] or 0) >= OUTCOME_BAR
            and (result["struggle"] or 0) >= STRUGGLE_BAR)


def _load_dir_labels(folder: Path) -> dict[str, dict]:
    return {p.stem: json.loads(p.read_text()) for p in sorted(folder.glob("*.json"))} if folder.is_dir() else {}


def report(target: Path = DEFAULT_DIR, rubric: str = PROMPT_VERSION) -> dict:
    """Everything the calibration decision needs, as data (see `format_report`)."""
    target = target.expanduser()
    meta = json.loads((target / "set.json").read_text(encoding="utf-8"))
    keys = [f"{s['agent']}-{s['session_id']}" for s in meta["sessions"]]
    mode_of = {f"{s['agent']}-{s['session_id']}": s.get("mode") or "?" for s in meta["sessions"]}
    labels_file = target / f"labels-{RUBRIC_VERSION}.json"
    human = json.loads(labels_file.read_text())["labels"] if labels_file.is_file() else {}
    human = {k: v for k, v in human.items() if k in keys}
    reference = {k: v for k, v in _load_dir_labels(target / "reference").items() if k in keys}
    rounds = check_rounds(target)
    check = rounds.get(1, [])  # the reference labels were made for round 1

    ref_check = agreement(reference, human, check) if reference and check else None
    use_reference = bool(ref_check and ref_check["n"] == len(check) and passes(ref_check))
    # The person's answers win field by field; the reference fills in the rest.
    gold = ({k: {**reference.get(k, {}), **human.get(k, {})} for k in {*reference, *human}}
            if use_reference else dict(human))
    person_checked = {mode_of[k] for k in human}

    models: dict[str, dict] = {}
    folder = target / "assessments" / f"rubric={rubric}"
    for model, (price_in, price_out) in MODELS.items():
        path = folder / f"{model}.jsonl"
        if not path.is_file():
            continue
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        answers = {r["key"]: from_answer(r["answer"]) for r in rows}
        # Batch answers cost half the list price; answers through Claude Code are
        # shown at list price, though a subscription does not bill them per call.
        cost = sum((r["input_tokens"] * price_in + r["output_tokens"] * price_out) / 1e6
                   / (1 if r.get("via") == "claude-code" else 2) for r in rows)
        result = agreement(answers, gold, keys)
        by_mode = {mode: agreement(answers, gold, [k for k in keys if mode_of[k] == mode])
                   for mode in sorted(set(mode_of.values()))}
        by_round = {n: agreement(answers, human, sessions) for n, sessions in rounds.items()}
        models[model] = {**result, "passes": passes(result), "by_mode": by_mode, "by_round": by_round, "batch_cost_usd": round(cost, 4),
                         "via": "claude-code" if any(r.get("via") == "claude-code" for r in rows) else "batch",
                         "answered": len(answers),
                         "disagreements": [
                             {"key": k, "model": {f: answers[k][f] for f in ("outcome", "primary_struggle")},
                              "gold": {f: gold[k][f] for f in ("outcome", "primary_struggle")}}
                             for k in keys if k in answers and k in gold and (
                                 answers[k]["outcome"] != gold[k]["outcome"]
                                 or answers[k]["primary_struggle"] != gold[k]["primary_struggle"])],
                         "outcomes": dict(Counter(a["outcome"] for a in answers.values()))}
    chosen = next((m for m in MODELS if m in models and models[m]["passes"]), None)
    return {"rubric": rubric, "sessions": len(keys), "human_labels": len(human), "reference_labels": len(reference),
            "check": {"sessions": len(check), "agreement": ref_check, "reference_used": use_reference},
            "gold": len(gold), "models": models, "person_checked_modes": sorted(person_checked), "recommended": chosen,
            "bar": {"outcome": OUTCOME_BAR, "struggle": STRUGGLE_BAR}}


def _pct(value: float | None) -> str:
    return "–" if value is None else f"{value * 100:.0f}%"


def format_report(r: dict) -> str:
    lines = [f"Rubric {r.get('rubric', '?')}. Calibration set: {r['sessions']} sessions; {r['human_labels']} labelled by a person, "
             f"{r['reference_labels']} reference labels."]
    check = r["check"]
    if check["agreement"]:
        a = check["agreement"]
        lines.append(f"Blind check of the reference labels on {a['n']} of {check['sessions']} sessions: "
                     f"outcome {_pct(a['outcome'])}, primary struggle {_pct(a['struggle'])} "
                     f"(within their struggle list {_pct(a['struggle_any'])}), task {_pct(a['task_kind'])}.")
        lines.append("Reference labels stand in for the unlabelled sessions." if check["reference_used"] else
                     "Reference labels are NOT used: the check is incomplete or below the bar, "
                     "so only the person's labels count.")
    lines.append(f"Comparing against {r['gold']} labelled sessions. Bar: outcome "
                 f"{_pct(r['bar']['outcome'])}, primary struggle {_pct(r['bar']['struggle'])}.")
    if not r["models"]:
        lines.append("No model answers yet: run `aif-insights calibrate run`.")
        return "\n".join(lines)
    lines.append("")
    lines.append(f"{'model':20} {'n':>3} {'outcome':>8} {'struggle':>9} {'in list':>8} {'task':>6} "
                 f"{'cost':>8}  verdict")
    if any(m["via"] == "claude-code" for m in r["models"].values()):
        lines.append("(answers through Claude Code: cost is the list-price equivalent, not a bill)")
    for model, m in r["models"].items():
        lines.append(f"{model:20} {m['n']:>3} {_pct(m['outcome']):>8} {_pct(m['struggle']):>9} "
                     f"{_pct(m['struggle_any']):>8} {_pct(m['task_kind']):>6} ${m['batch_cost_usd']:>7.3f}  "
                     + ("passes" if m["passes"] else "below the bar"))
    lines.append("")
    lines.append("By mode (outcome / primary struggle):")
    for model, m in r["models"].items():
        lines.append(f"  {model:20} " + "  ".join(
            f"{mode} {_pct(a['outcome'])} / {_pct(a['struggle'])} (n {a['n']})"
            for mode, a in m.get("by_mode", {}).items()))
    if any(len(m.get("by_round", {})) > 1 for m in r["models"].values()):
        lines.append("")
        lines.append("By check round, against your answers only (outcome / primary struggle):")
        for model, m in r["models"].items():
            lines.append(f"  {model:20} " + "  ".join(
                f"round {n} {_pct(a['outcome'])} / {_pct(a['struggle'])} (n {a['n']})"
                for n, a in m["by_round"].items()))
        lines.append("  A rubric changed after round 1 was tuned on it: the later rounds are the fair score.")
    unchecked = sorted({mode for m in r["models"].values() for mode in m.get("by_mode", {})}
                       - set(r.get("person_checked_modes", [])))
    if unchecked:
        lines.append(f"  {', '.join(unchecked)} sessions are compared against reference labels only: "
                     "no person checked that mode.")
    lines.append("")
    lines.append(f"Recommended: {r['recommended']} (the cheapest model that clears the bar)."
                 if r["recommended"] else "No model clears the bar: keep the default (Sonnet) and "
                 "look at the disagreements below before trusting any.")
    for model, m in r["models"].items():
        if m["disagreements"]:
            lines.append(f"\n{model} disagrees on {len(m['disagreements'])} sessions:")
            lines.extend(f"  {d['key']}: model {d['model']['outcome']}/{d['model']['primary_struggle']}, "
                         f"label {d['gold']['outcome']}/{d['gold']['primary_struggle']}"
                         for d in m["disagreements"])
    return "\n".join(lines)
