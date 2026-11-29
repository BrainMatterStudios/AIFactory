"""Phase A3, step 1: session digests and a hand-labelled calibration set.

    aif-insights calibrate sample [--user NAME] [--n 30] [--seed 1]
    aif-insights calibrate digest AGENT SESSION_ID [--user NAME]
    aif-insights calibrate check [--n 10] [--seed 7] [--round 2 --user NAME]
    aif-insights calibrate labels FILE

Before an LLM rubric is trusted, people label a sample of sessions and the
rubric's answers are compared against theirs (REVIEW §4.3: at least 90%
agreement on outcome and 75% on the primary struggle category).

* `digest()` turns one session into a compact, deterministic timeline: what
  the person asked, what the agent said, which files it read and edited, which
  commands failed, test runs and their results, interruptions, and how it
  ended. Both the people labelling and the model see this digest, never the raw
  transcript, so they judge the same evidence.
* `sample` picks agent sessions spread over agent and mode, with a fixed seed,
  and writes each digest and a labelling page. Batch calls are left out, and so
  are empty sessions (no prompt and no tool call: nothing to judge) and
  sessions whose main thread is missing from the archive.
* `check` draws the person's blind check: interactive sessions only (the ones
  the person was in and remembers), each shown as a short card (their own
  messages, the agent message each one answered, and how the session ended)
  with two questions: the outcome and the main struggle. Headless sessions,
  often launched by another agent, are left to the reference labels. A later
  round (`--round 2`) draws fresh interactive sessions from the archive and
  adds them to the set, so a rubric tuned on round 1 is scored on sessions it
  was not tuned on.
* `labels` checks and stores the file the labelling page or the check page
  exports.

Everything is written under `~/.local/share/aif-insights/calibration/`. It holds
private data (prompts and agent messages from redacted transcripts): keep it on
this machine and never commit it. The labels are hand work: keep a copy.
"""
from __future__ import annotations

import gzip
import html
import json
import math
import random
import re
from collections import Counter
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path

from aif_insights.derive import DEFAULT_CACHE, DEFAULT_OUT, latest_parts
from aif_insights.normalize import Command, Part, is_test, parse_part
from aif_insights.signals import Session, fold, test_outcome
from aif_insights.sources import CLAUDE

DEFAULT_DIR = DEFAULT_OUT.parent / "calibration"
RUBRIC_VERSION = "v0"

# --- the rubric's closed vocabularies (REVIEW §4.2) ---------------------------
TASK_KINDS = ["feature", "bugfix", "refactor", "investigation", "ops", "docs", "other"]
OUTCOMES = ["completed", "partial", "abandoned", "failed"]
STRUGGLES = ["env_setup", "tool_misuse", "test_loop", "spec_ambiguity", "wrong_approach",
             "context_loss", "missing_knowledge", "flaky_ci", "permission_friction",
             "scope_creep", "model_error", "other"]
ROOT_CAUSES = ["repo_docs", "agent_config", "tooling", "task_spec", "model_capability",
               "external", "unknown"]
CORRECTIONS = ["all", "some", "none", "n/a"]
#: What the labelling page asks for each session. `primary_struggle` "none"
#: means the session went smoothly.
LABEL_FIELDS = {
    "task_kind": TASK_KINDS,
    "outcome": OUTCOMES,
    "primary_struggle": ["none", *STRUGGLES],
    "root_cause": ["", *ROOT_CAUSES],
    "corrections_justified": CORRECTIONS,
}
#: What the short blind check asks: the two fields the bar is measured on.
CHECK_FIELDS = ("outcome", "primary_struggle")

# --- digest budget -------------------------------------------------------------
#: About 12K tokens. Long sessions are compressed to fit (see `_fit`).
MAX_CHARS = 48_000
_SAY = 300           # an agent message in the middle of a turn
_SAY_BEFORE_HUMAN = 800  # the agent message a person then answered
_FINAL = 1500        # the agent's last message
_ASK = 1500          # a prompt
_CMD = 140           # a shell command
_TEST_TAIL = 400     # the end of a test run's output
_OUTCOME_CMD = re.compile(r"^(?:git\s+(?:commit|push|merge|rebase|reset|revert)|gh\s+pr\s+\w+)")
_EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit", "apply_patch"}


# --- loading sessions from the local archive cache ------------------------------

def _cache_objects(cache: Path, agent: str | None = None, user: str | None = None
                   ) -> list[tuple[str, int]]:
    root = cache / "raw"
    if agent:
        root = root / agent
        if user:
            root = root / user
    return [(p.relative_to(cache).as_posix(), p.stat().st_size)
            for p in root.rglob("*.jsonl.gz") if p.is_file()]


def _parse(cache: Path, key: str, agent: str, session_id: str, part: str, timeline: bool) -> Part:
    text = gzip.decompress((cache / key).read_bytes()).decode("utf-8", "replace")
    return parse_part(agent, session_id, part, text.split("\n"), timeline=timeline)


def load_session(cache: Path, agent: str, user: str, session_id: str) -> Session:
    """One session, with its subagents, parsed with timelines. Codex subagents
    are separate threads that name their parent, so all of the user's Codex
    threads are read once (without timelines) to find the members."""
    cache = cache.expanduser()
    refs, _ = latest_parts(_cache_objects(cache, agent, user))
    if agent == CLAUDE:
        members = [r for r in refs if r.session_id == session_id]
    else:
        light = [(r.user, _parse(cache, r.key, r.agent, r.session_id, r.part, False)) for r in refs]
        group = next((s for s in fold(light) if s.session_id == session_id), None)
        ids = {p.session_id for p in group.parts} if group else set()
        members = [r for r in refs if r.session_id in ids]
    if not members:
        raise FileNotFoundError(f"{agent} session {session_id} of {user} is not in {cache}: "
                                "run `aif-insights extract` first")
    parts = [(r.user, _parse(cache, r.key, r.agent, r.session_id, r.part, True)) for r in members]
    sessions = [s for s in fold(parts) if s.session_id == session_id]
    if not sessions:
        raise FileNotFoundError(f"{agent} session {session_id}: no main thread in the archive")
    return sessions[0]


# --- the digest ---------------------------------------------------------------

def _clock(ts: str | None) -> str:
    return ts[11:16] if ts and len(ts) >= 16 else "--:--"


def _cut(text: str, limit: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _tail(text: str, lines: int = 4, limit: int = _TEST_TAIL) -> str:
    kept = [line.strip() for line in text.strip().splitlines()
            if line.strip() and not line.strip().lower().startswith("exit code")][-lines:]
    return _cut(" | ".join(kept), limit)


def _events(main: Part) -> list[tuple[str, int, str, dict]]:
    """Everything that happened in the main thread, as (timestamp, order, kind, data)."""
    events: list[tuple[str, int, str, dict]] = []
    seq = 0

    def add(ts: str | None, kind: str, **data) -> None:
        nonlocal seq
        seq += 1
        events.append((ts or "", seq, kind, data))

    for h in main.humans:
        add(h.ts, "human", role=h.kind, text=h.text)
    for ts, kind, tool, text in main.timeline or []:
        add(ts, kind, tool=tool, text=text)
    command_calls = set()
    for c in main.commands:
        command_calls.add(c.source.split("#")[0])
        add(c.ts, "command", command=c)
    for call in main.calls.values():
        if call.ok is False and call.call_id not in command_calls:
            add(call.ts, "tool_error", tool=call.tool, error=call.error_class or "error")
    for repo, number, ts in main.pr_links:
        add(ts, "pr", text=f"{repo}#{number}")
    events.sort(key=lambda e: (e[0], e[1]))
    return events


def _command_line(c: Command) -> tuple[str, bool]:
    """(line, notable). Tests, failures and git/PR steps are notable; other
    successful commands are only counted."""
    text = _cut(c.text, _CMD)
    if is_test(c.text):
        passed = test_outcome(c)
        verdict = "passed" if passed else "FAILED" if passed is False else "result unknown"
        tail = f": {_tail(c.output)}" if passed is False and c.output else ""
        return f"TEST `{text}` → {verdict}{tail}", True
    if c.ok is False:
        code = f" (exit {c.exit_code})" if c.exit_code is not None else ""
        return f"COMMAND FAILED{code} `{text}`", True
    first = c.text.strip().split("\n")[0]
    if _OUTCOME_CMD.match(first):
        return f"RAN `{text}`", True
    return f"`{text}`", False


def _lines(main: Part) -> list[str]:
    events = _events(main)
    out: list[str] = []
    quiet: Counter = Counter()
    edits: list[str] = []
    said: dict[int, str] = {}  # full text of agent messages, by line index
    last_say: int | None = None
    started: list[str] = []  # when the steps waiting in `quiet` and `edits` began

    def hold(ts: str) -> None:
        if not started:
            started.append(ts)

    def flush() -> None:
        at = _clock(started[0]) if started else "--:--"
        if quiet:
            parts = ", ".join(f"{name} ×{n}" if n > 1 else name for name, n in quiet.most_common())
            out.append(f"{at} (also: {parts})")
            quiet.clear()
        if edits:
            out.append(f"{at} EDITED {', '.join(dict.fromkeys(edits))}")
            edits.clear()
        started.clear()

    for ts, _, kind, data in events:
        if kind == "tool" and data["tool"] in _EDIT_TOOLS and data["text"]:
            hold(ts)
            edits.append(data["text"].split("/")[-1] if len(data["text"]) > 60 else data["text"])
            continue
        if kind == "tool":
            hold(ts)
            quiet[data["tool"]] += 1
            continue
        if kind == "command":
            line, notable = _command_line(data["command"])
            if not notable:
                hold(ts)
                quiet["shell"] += 1
                continue
            flush()
            out.append(f"{_clock(ts)} {line}")
            continue
        flush()
        if kind == "human" and data["role"] == "interrupt":
            out.append(f"{_clock(ts)} INTERRUPTED by the person")
        elif kind == "human":
            if last_say is not None:  # the message the person was answering: keep more of it
                out[last_say] = out[last_say].split(" AGENT: ", 1)[0] + " AGENT: " + \
                    _cut(said[last_say], _SAY_BEFORE_HUMAN)
            out.append(f"{_clock(ts)} PERSON: {_cut(data['text'], _ASK)}")
            last_say = None
        elif kind == "say":
            out.append(f"{_clock(ts)} AGENT: {_cut(data['text'], _SAY)}")
            last_say = len(out) - 1
            said[last_say] = data["text"]
        elif kind == "tool_error":
            out.append(f"{_clock(ts)} TOOL ERROR {data['tool']}: {data['error']}")
        elif kind == "pr":
            out.append(f"{_clock(ts)} PR {data['text']}")
    flush()
    return out


def _final_message(main: Part) -> str:
    says = [text for _ts, kind, _tool, text in main.timeline or [] if kind == "say"]
    return _cut(says[-1], _FINAL) if says else "(none)"


def _header(session: Session, row: dict | None) -> list[str]:
    main = session.main
    assert main is not None
    first, last = (main.timestamps[0], main.timestamps[-1]) if main.timestamps else (None, None)
    tests = [c for p in session.parts for c in p.commands if is_test(c.text)]
    failed = sum(1 for c in tests if test_outcome(c) is False)
    calls = sum(len(p.calls) for p in session.parts)
    errors = sum(1 for p in session.parts for c in p.calls.values() if c.ok is False)
    head = [
        f"SESSION {session.agent} · {(row or {}).get('mode') or main.entrypoint or '?'} · "
        f"project {(row or {}).get('project') or (main.cwd or '?').rstrip('/').split('/')[-1]}"
        + (f" · branch {', '.join(main.branches[:3])}" if main.branches else ""),
        f"time {first or '?'} → {last or '?'}"
        + (f" ({(row or {}).get('wall_min')} min, {(row or {}).get('active_min')} active)"
           if row else ""),
        f"models {', '.join(main.models) or '?'} · tool calls {calls} ({errors} failed) · "
        f"test runs {len(tests)} ({failed} failed) · compactions {main.compactions}",
    ]
    if session.subagents:
        sub_calls = sum(len(p.calls) for p in session.subagents)
        head.append(f"subagents {len(session.subagents)} ({sub_calls} tool calls; "
                    "their steps are not listed)")
    if row:
        done = [name for name, flag in (("committed", row.get("committed")),
                                         ("pushed", row.get("pushed")),
                                         ("opened a PR", row.get("pr_opened"))) if flag]
        head.append("git: " + (", ".join(done) if done else "no commit, push or PR seen"))
    return head


def _size(lines: list[str]) -> int:
    return sum(len(x) + 7 for x in lines)  # + the "[n] " number and newline


def _shorten(lines: list[str]) -> list[str]:
    """Agent messages cut to 120 characters (a person's words are kept)."""
    return [(x.split(" AGENT: ", 1)[0] + " AGENT: " + _cut(x.split(" AGENT: ", 1)[1], 120))
            if " AGENT: " in x and " PERSON: " not in x else x for x in lines]


def _fit(lines: list[str], budget: int) -> list[str]:
    """Keep the timeline within `budget` characters: first shorten agent
    messages, then drop the middle, keeping the start and the end."""
    def size(items: list[str]) -> int:
        return sum(len(x) + 7 for x in items)  # + the "[n] " number and newline

    if size(lines) <= budget:
        return lines
    lines = _shorten(lines)
    if size(lines) <= budget:
        return lines
    head, tail, used = [], [], 0
    i, j = 0, len(lines) - 1
    while i <= j:  # alternate from both ends so start and end are both kept
        for side in ("head", "tail"):
            if i > j:
                break
            item = lines[i] if side == "head" else lines[j]
            if used + len(item) + 7 > budget - 80:
                i = j + 1
                break
            used += len(item) + 7
            if side == "head":
                head.append(item)
                i += 1
            else:
                tail.insert(0, item)
                j -= 1
    omitted = len(lines) - len(head) - len(tail)
    return [*head, f"[… {omitted} timeline lines omitted to fit …]", *tail] if omitted else lines


def digest(session: Session, row: dict | None = None, budget: int = MAX_CHARS) -> str:
    """A compact, deterministic view of one session for labelling and the
    rubric. `row` is the session's row from the session table, if known."""
    if session.main is None:
        raise ValueError(f"session {session.session_id} has no main thread")
    head = _header(session, row)
    final = f"FINAL AGENT MESSAGE: {_final_message(session.main)}"
    timeline = _fit(_lines(session.main), budget - sum(len(x) + 1 for x in head) - len(final) - 40)
    # Number the real lines only, so "[12]" means the same line to labeller and model.
    out, n = [], 0
    for line in timeline:
        if line.startswith("[…"):
            out.append(line)
        else:
            n += 1
            out.append(f"[{n}] {line}")
    return "\n".join([*head, "", "TIMELINE", *out, "", final])


#: A long session is read in parts of about MAX_CHARS each, at most MAX_PARTS
#: (beyond that the parts grow instead). Each part repeats the last
#: PART_OVERLAP lines of the one before, and the final judgement sees the first
#: and last EDGE_LINES lines beside the notes on every part.
MAX_PARTS = 12
PART_OVERLAP = 5
EDGE_LINES = 40


def read_in_parts(session: Session, row: dict | None = None, budget: int = MAX_CHARS,
                  max_parts: int = MAX_PARTS) -> dict:
    """The session's digest, and, when its timeline does not fit `budget`,
    the parts to read it in instead of dropping the middle.

    Returns {"digest", "parts", "opening", "closing"}. For a session that fits,
    `digest` is exactly `digest()` and `parts` is empty. For a long one,
    `digest` is the whole timeline (agent messages shortened), numbered once,
    so a line number means the same line in every part, in the notes and on
    the review page."""
    if session.main is None:
        raise ValueError(f"session {session.session_id} has no main thread")
    head = _header(session, row)
    final = f"FINAL AGENT MESSAGE: {_final_message(session.main)}"
    room = budget - sum(len(x) + 1 for x in head) - len(final) - 40
    lines = _lines(session.main)
    if _size(lines) <= room or _size(_shorten(lines)) <= room:
        return {"digest": digest(session, row, budget), "parts": [], "opening": "", "closing": ""}
    numbered = [f"[{i}] {x}" for i, x in enumerate(_shorten(lines), 1)]
    total = len(numbered)
    part_room = max(room, -(-sum(len(x) + 1 for x in numbered) // max_parts) + 200)
    spans, start, used = [], 0, 0
    for i, line in enumerate(numbered):
        if used and used + len(line) + 1 > part_room:
            spans.append((start, i))
            start, used = i, 0
        used += len(line) + 1
    spans.append((start, total))
    parts = []
    for n, (a, b) in enumerate(spans, 1):
        before = numbered[max(0, a - PART_OVERLAP):a]
        parts.append("\n".join([
            *head, "", f"TIMELINE PART {n} OF {len(spans)}: lines {a + 1}-{b} of {total}",
            *(["(the last lines of the part before, for context only)", *before, "---"] if before else []),
            *numbered[a:b], *(["", final] if b == total else [])]))
    return {"digest": "\n".join([*head, "", "TIMELINE", *numbered, "", final]), "parts": parts,
            "opening": "\n".join([*head, "", f"OPENING (lines 1-{min(EDGE_LINES, total)} of {total})",
                                  *numbered[:EDGE_LINES]]),
            "closing": "\n".join([f"CLOSING (lines {max(1, total - EDGE_LINES + 1)}-{total} of {total})",
                                  *numbered[-EDGE_LINES:], "", final])}


# --- the calibration sample ----------------------------------------------------

def _quotas(sizes: dict[tuple, int], n: int) -> dict[tuple, int]:
    """Share `n` over groups by the square root of their size (so small groups
    are still seen), at least one each, never more than a group has."""
    weights = {k: math.sqrt(v) for k, v in sizes.items() if v}
    total = sum(weights.values()) or 1
    raw = {k: n * w / total for k, w in weights.items()}
    quota = {k: min(sizes[k], max(1, math.floor(v))) for k, v in raw.items()}
    for k in sorted(raw, key=lambda k: raw[k] - math.floor(raw[k]), reverse=True):
        if sum(quota.values()) >= n:
            break
        if quota[k] < sizes[k]:
            quota[k] += 1
    while sum(quota.values()) < n and any(quota[k] < sizes[k] for k in quota):
        k = max((k for k in quota if quota[k] < sizes[k]), key=lambda k: sizes[k] - quota[k])
        quota[k] += 1
    return quota


def choose(rows: Iterable[dict], n: int, seed: int) -> list[dict]:
    """Pick `n` sessions spread over (agent, mode), reproducibly."""
    groups: dict[tuple, list[dict]] = {}
    for r in sorted(rows, key=lambda r: (r["agent"], r["session_id"])):
        groups.setdefault((r["agent"], r["mode"]), []).append(r)
    quota = _quotas({k: len(v) for k, v in groups.items()}, n)
    rng = random.Random(seed)
    picked = []
    for key in sorted(groups):
        picked += rng.sample(groups[key], quota.get(key, 0))
    return sorted(picked, key=lambda r: (r["agent"], r["first_ts"] or ""))


def _session_rows(out: Path, user: str) -> list[dict]:
    import duckdb

    table = (out.expanduser() / "sessions").as_posix()
    if not Path(table).is_dir():
        raise FileNotFoundError(f"no session table at {table}: run `aif-insights extract` first")
    cur = duckdb.connect().execute(
        f"SELECT agent, \"user\", session_id::VARCHAR AS session_id, mode, kind, project, "
        f"first_ts::VARCHAR AS first_ts, wall_min, active_min, tool_calls, prompts, committed, pushed, "
        f"pr_opened FROM read_parquet('{table}/*/*.parquet', hive_partitioning = true) "
        f"WHERE kind = 'agent' AND \"user\" = ? AND has_main "
        f"AND NOT (prompts = 0 AND tool_calls = 0)", [user])
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]


def sample(user: str, n: int = 30, seed: int = 1, *, out: Path = DEFAULT_OUT,
           cache: Path = DEFAULT_CACHE, target: Path = DEFAULT_DIR, progress=None) -> dict:
    """Pick the set, write each digest and the labelling page. An existing set
    is kept: change the seed or remove the folder to draw a new one."""
    target = target.expanduser()
    set_file = target / "set.json"
    if set_file.is_file():
        chosen = json.loads(set_file.read_text(encoding="utf-8"))["sessions"]
    else:
        chosen = choose(_session_rows(out, user), n, seed)
    digests = []
    for i, row in enumerate(chosen, 1):
        if progress:
            progress(f"digest {i}/{len(chosen)}: {row['agent']} {row['session_id']}")
        session = load_session(cache, row["agent"], row["user"], row["session_id"])
        digests.append({**row, "digest": digest(session, row)})
    (target / "digests").mkdir(parents=True, exist_ok=True)
    for d in digests:
        (target / "digests" / f"{d['agent']}-{d['session_id']}.txt").write_text(d["digest"], encoding="utf-8")
    meta = {"rubric": RUBRIC_VERSION, "user": user, "seed": seed,
            "created": datetime.now().astimezone().isoformat(timespec="seconds"),
            "sessions": [{k: v for k, v in d.items() if k != "digest"} for d in digests]}
    if not set_file.is_file():
        set_file.write_text(json.dumps(meta, indent=1, default=str), encoding="utf-8")
    page = target / "label.html"
    page.write_text(label_page(digests), encoding="utf-8")
    sizes = [len(d["digest"]) for d in digests]
    return {"sessions": len(digests), "page": str(page), "dir": str(target),
            "by_group": dict(Counter(f"{d['agent']} {d['mode']}" for d in digests)),
            "digest_chars": (min(sizes), sorted(sizes)[len(sizes) // 2], max(sizes)) if sizes else ()}


# --- labels ----------------------------------------------------------------------

def check_labels(data: dict, expected: Iterable[str], fields: Iterable[str] | None = None) -> list[str]:
    """Problems with an exported label file, or [] when it is complete.
    `fields` limits the check to some label fields (the short check's two)."""
    fields = set(LABEL_FIELDS if fields is None else fields)
    problems = []
    labels = data.get("labels") if isinstance(data, dict) else None
    if not isinstance(labels, dict):
        return ["not a label export: no `labels` object"]
    for key in expected:
        entry = labels.get(key)
        if not isinstance(entry, dict):
            problems.append(f"{key}: not labelled")
            continue
        for field_name, allowed in LABEL_FIELDS.items():
            if field_name not in fields:
                continue
            value = entry.get(field_name, "")
            if field_name == "root_cause" and entry.get("primary_struggle") in (None, "none"):
                continue  # no struggle, so no root cause
            if value not in allowed or value == "":
                problems.append(f"{key}: {field_name} is {value!r}")
        if fields != set(LABEL_FIELDS):
            continue  # the short check asks no more
        extra = entry.get("other_struggles") or []
        if not isinstance(extra, list) or any(s not in STRUGGLES for s in extra):
            problems.append(f"{key}: other_struggles must be a list of struggle categories")
    return problems


def store_labels(source: Path, target: Path = DEFAULT_DIR) -> dict:
    target = target.expanduser()
    data = json.loads(Path(source).expanduser().read_text(encoding="utf-8"))
    if isinstance(data, dict) and data.get("kind") == "check":
        # The short blind check: only its sessions, only its two questions.
        expected = json.loads(_check_file(target, int(data.get("round") or 1)).read_text(
            encoding="utf-8"))["sessions"]
        problems = check_labels(data, expected, CHECK_FIELDS)
    else:
        meta = json.loads((target / "set.json").read_text(encoding="utf-8"))
        expected = [f"{s['agent']}-{s['session_id']}" for s in meta["sessions"]]
        problems = check_labels(data, expected)
    labelled = len(expected) - sum(1 for p in problems if p.endswith("not labelled"))
    stored = target / f"labels-{RUBRIC_VERSION}.json"
    if stored.is_file() and isinstance(data, dict) and isinstance(data.get("labels"), dict):
        # Rounds add up: earlier labels stay unless this export labels the same session.
        earlier = json.loads(stored.read_text(encoding="utf-8")).get("labels") or {}
        data = {**data, "labels": {**earlier, **data["labels"]}}
    stored.write_text(json.dumps(data, indent=1, sort_keys=True), encoding="utf-8")
    return {"labelled": labelled, "expected": len(expected), "problems": problems, "stored": str(stored)}


# --- the labelling page --------------------------------------------------------------

_HELP = {
    "outcome": "completed: the asked work was done · partial: some of it · abandoned: the person "
               "stopped or moved on · failed: the agent could not do it",
    "primary_struggle": "the one thing that cost the most time or caused the outcome; none if it went smoothly",
    "root_cause": "what the factory could change to prevent it: repo_docs = CLAUDE.md / AGENTS.md, "
                  "agent_config = settings, hooks, skills",
    "corrections_justified": "were the person's corrections and interruptions needed? n/a if there were none",
}
_STRUGGLE_HELP = {
    "env_setup": "installing, versions, environment not ready",
    "tool_misuse": "used a tool wrongly (bad edits, wrong flags)",
    "test_loop": "ran the same failing tests again and again",
    "spec_ambiguity": "the request was unclear or under-specified",
    "wrong_approach": "went down a path that had to be undone",
    "context_loss": "forgot earlier facts, often after compaction",
    "missing_knowledge": "did not know the repo, API or domain",
    "flaky_ci": "CI or tests failing for unrelated reasons",
    "permission_friction": "blocked by permissions or approvals",
    "scope_creep": "did more than was asked",
    "model_error": "plain mistake or hallucination",
    "other": "anything else",
}


def label_page(digests: list[dict]) -> str:
    """One self-contained page: each session's digest beside a short form.
    Answers are kept in this browser as you go; "Export" saves the file that
    `aif-insights calibrate labels` reads."""
    def options(values: list[str], blank: str = "choose…") -> str:
        return f'<option value="">{blank}</option>' + "".join(
            f'<option value="{v}">{v}</option>' for v in values if v)

    cards = []
    for i, d in enumerate(digests, 1):
        key = f"{d['agent']}-{d['session_id']}"
        struggles = "".join(
            f'<label class="chip" title="{html.escape(_STRUGGLE_HELP[s])}"><input type="checkbox" '
            f'name="other_struggles" value="{s}">{s}</label>' for s in STRUGGLES)
        cards.append(f"""
<section class="card" data-key="{html.escape(key)}" id="s{i}">
  <header><h2>{i}. {html.escape(d['agent'])} · {html.escape(str(d.get('mode')))} ·
  {html.escape(str(d.get('project') or '?'))}</h2><span class="status"></span></header>
  <div class="cols">
    <pre class="digest">{html.escape(d['digest'])}</pre>
    <form>
      <label>Task kind<select name="task_kind">{options(TASK_KINDS)}</select></label>
      <label>Outcome<select name="outcome">{options(OUTCOMES)}</select>
        <small>{html.escape(_HELP['outcome'])}</small></label>
      <label>Primary struggle<select name="primary_struggle">{options(["none", *STRUGGLES])}</select>
        <small>{html.escape(_HELP['primary_struggle'])}</small></label>
      <label>Root cause of it<select name="root_cause">{options(ROOT_CAUSES, "—")}</select>
        <small>{html.escape(_HELP['root_cause'])}</small></label>
      <fieldset><legend>Other struggles (optional)</legend>{struggles}</fieldset>
      <label>Corrections justified<select name="corrections_justified">{options(CORRECTIONS)}</select>
        <small>{html.escape(_HELP['corrections_justified'])}</small></label>
      <label>Note (optional)<textarea name="note" rows="2"></textarea></label>
    </form>
  </div>
</section>""")
    intro = ("Read each digest and answer from what it shows. Answers are saved in this browser as you go. "
             "When done, export and run <code>aif-insights calibrate labels &lt;file&gt;</code>. This page "
             "holds private data: keep it on this machine.")
    complete = ("v && v.task_kind && v.outcome && v.primary_struggle && v.corrections_justified && "
                '(v.primary_struggle === "none" || v.root_cause)')
    return _page(f"Rubric labels ({RUBRIC_VERSION})", intro, cards,
                 [f"{d['agent']}-{d['session_id']}" for d in digests],
                 store=f"aif-labels-{RUBRIC_VERSION}", complete=complete, kind="labels")


def _page(title: str, intro: str, cards: list[str], keys: list[str], *, store: str, complete: str,
          kind: str, round_: int = 1) -> str:
    """The page around the cards: answers kept in this browser, export and import."""
    keys = json.dumps(keys)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title>
<style>
:root {{ color-scheme: light; --bg:#fcfcfb; --card:#fff; --ink:#0b0b0b; --ink-2:#52514e; --rule:#e4e3df;
  --accent:#2a78d6; --ok:#0a7a45; }}
@media (prefers-color-scheme: dark) {{ :root:not([data-theme="light"]) {{ color-scheme: dark;
  --bg:#1a1a19; --card:#222221; --ink:#f0efec; --ink-2:#c3c2b7; --rule:#3a3a38; --accent:#3987e5; --ok:#3fb97a; }} }}
:root[data-theme="dark"] {{ color-scheme: dark; --bg:#1a1a19; --card:#222221; --ink:#f0efec; --ink-2:#c3c2b7;
  --rule:#3a3a38; --accent:#3987e5; --ok:#3fb97a; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; padding:0 16px 64px; background:var(--bg); color:var(--ink);
  font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }}
main {{ max-width:1400px; margin:0 auto; }}
.bar {{ position:sticky; top:0; z-index:2; background:var(--bg); border-bottom:1px solid var(--rule);
  padding:12px 0; display:flex; flex-wrap:wrap; gap:8px 16px; align-items:center; }}
.bar h1 {{ font-size:18px; margin:0 12px 0 0; }}
.bar .count {{ color:var(--ink-2); }}
button {{ font:inherit; padding:6px 12px; border-radius:6px; border:1px solid var(--rule);
  background:var(--card); color:var(--ink); cursor:pointer; }}
button.primary {{ background:var(--accent); border-color:var(--accent); color:#fff; }}
.intro {{ color:var(--ink-2); max-width:900px; }}
.card {{ background:var(--card); border:1px solid var(--rule); border-radius:10px; margin:16px 0; padding:12px 14px; }}
.card header {{ display:flex; justify-content:space-between; gap:8px; align-items:baseline; }}
.card h2 {{ font-size:15px; margin:0 0 8px; }}
.status {{ font-size:12.5px; color:var(--ink-2); white-space:nowrap; }}
.status.done {{ color:var(--ok); }}
.cols {{ display:grid; grid-template-columns:minmax(0,1fr) 340px; gap:16px; }}
@media (max-width: 900px) {{ .cols {{ grid-template-columns:1fr; }} }}
pre.digest {{ margin:0; max-height:70vh; overflow:auto; white-space:pre-wrap; word-break:break-word;
  font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace; background:var(--bg); border:1px solid var(--rule);
  border-radius:6px; padding:10px; }}
form {{ display:flex; flex-direction:column; gap:10px; }}
form label {{ display:flex; flex-direction:column; gap:3px; font-weight:600; font-size:13px; }}
select, textarea {{ font:inherit; font-weight:400; padding:5px; border-radius:6px; border:1px solid var(--rule);
  background:var(--card); color:var(--ink); }}
small {{ font-weight:400; color:var(--ink-2); font-size:12px; }}
fieldset {{ border:1px solid var(--rule); border-radius:6px; padding:6px 8px; margin:0; }}
legend {{ font-weight:600; font-size:13px; }}
.brief p {{ margin:0 0 8px; }}
.brief .who {{ font-weight:600; font-size:12px; color:var(--ink-2); text-transform:uppercase; letter-spacing:.03em; }}
.brief .agent {{ color:var(--ink-2); border-left:3px solid var(--rule); padding-left:8px; }}
.brief .person {{ border-left:3px solid var(--accent); padding-left:8px; white-space:pre-wrap; }}
.brief .end {{ border-left:3px solid var(--ok); padding-left:8px; }}
.facts {{ color:var(--ink-2); font-size:12.5px; margin:0 0 10px; }}
details {{ margin-top:8px; }} summary {{ cursor:pointer; color:var(--accent); }}
.brief + form {{ position:sticky; top:64px; align-self:start; }}
.radios label {{ flex-direction:row !important; align-items:center; gap:6px; font-weight:400 !important; }}
.chip {{ display:inline-flex !important; flex-direction:row !important; align-items:center; gap:4px;
  font-weight:400 !important; font-size:12.5px !important; margin:2px 10px 2px 0; }}
</style></head>
<body><main>
<div class="bar"><h1>{html.escape(title)}</h1><span class="count" id="count"></span>
<button class="primary" id="export">Export labels</button>
<label><button type="button" id="importBtn">Import…</button><input type="file" id="import" accept=".json" hidden></label></div>
<p class="intro">{intro}</p>
{"".join(cards)}
</main>
<script>
const KEYS = {keys};
const STORE = "{store}";
function load() {{ try {{ return JSON.parse(localStorage.getItem(STORE) || "{{}}"); }} catch (e) {{ return {{}}; }} }}
function save(all) {{ try {{ localStorage.setItem(STORE, JSON.stringify(all)); }} catch (e) {{}} }}
function read(card) {{
  const f = card.querySelector("form"), out = {{}};
  for (const el of f.elements) {{
    if (!el.name) continue;
    if (el.type === "checkbox") {{ out[el.name] = out[el.name] || []; if (el.checked) out[el.name].push(el.value); }}
    else if (el.type === "radio") {{ if (el.checked) out[el.name] = el.value; else if (!(el.name in out)) out[el.name] = ""; }}
    else out[el.name] = el.value;
  }}
  return out;
}}
function fill(card, v) {{
  const f = card.querySelector("form");
  for (const el of f.elements) {{
    if (!el.name || !(el.name in v)) continue;
    if (el.type === "checkbox") el.checked = (v[el.name] || []).includes(el.value);
    else if (el.type === "radio") el.checked = v[el.name] === el.value;
    else el.value = v[el.name];
  }}
}}
function complete(v) {{ return {complete}; }}
function refresh() {{
  const all = load(); let done = 0;
  for (const card of document.querySelectorAll(".card")) {{
    const ok = complete(all[card.dataset.key]);
    done += ok ? 1 : 0;
    const s = card.querySelector(".status");
    s.textContent = ok ? "done" : "to do"; s.classList.toggle("done", !!ok);
  }}
  document.getElementById("count").textContent = done + " of " + KEYS.length + " labelled";
}}
const all = load();
for (const card of document.querySelectorAll(".card")) {{
  if (all[card.dataset.key]) fill(card, all[card.dataset.key]);
  card.querySelector("form").addEventListener("change", () => {{
    const now = load(); now[card.dataset.key] = read(card); save(now); refresh();
  }});
  const note = card.querySelector("textarea");
  if (note) note.addEventListener("input", () => {{
    const now = load(); now[card.dataset.key] = read(card); save(now);
  }});
}}
refresh();
document.getElementById("export").addEventListener("click", () => {{
  const data = {{ rubric: "{RUBRIC_VERSION}", kind: "{kind}", round: {round_}, exported: new Date().toISOString(), labels: load() }};
  const blob = new Blob([JSON.stringify(data, null, 1)], {{ type: "application/json" }});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "{kind}-{RUBRIC_VERSION}{'' if round_ == 1 else '-' + str(round_)}.json"; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}});
document.getElementById("importBtn").addEventListener("click", () => document.getElementById("import").click());
document.getElementById("import").addEventListener("change", async (e) => {{
  const file = e.target.files[0]; if (!file) return;
  try {{
    const data = JSON.parse(await file.text());
    if (data && data.labels) {{ save(data.labels);
      for (const card of document.querySelectorAll(".card")) if (data.labels[card.dataset.key]) fill(card, data.labels[card.dataset.key]);
      refresh(); }}
  }} catch (err) {{ console.log("import failed", err); }}
}});
</script>
</body></html>
"""


# --- the short blind check -----------------------------------------------------------

_LINE = re.compile(r"^\[(\d+)\] (\S+) (PERSON|AGENT|INTERRUPTED)\b:? ?(.*)$")
_IDE_CONTEXT = re.compile(r"^# Context from my IDE setup:.*?## My request for Codex:\s*", re.S)


def brief(text: str, agent_limit: int = 500, person_limit: int = 1500) -> dict:
    """The parts of a digest a person can judge from memory: the header facts,
    each of their messages with the agent message it answered, and the end."""
    head, _, rest = text.partition("\nTIMELINE\n")
    timeline, _, final = rest.partition("\nFINAL AGENT MESSAGE:")
    turns, last_agent = [], None
    for line in timeline.splitlines():
        m = _LINE.match(line)
        if not m:
            continue
        n, clock, kind, body = m.groups()
        if kind == "AGENT":
            last_agent = body
            continue
        if kind == "PERSON":
            body = _IDE_CONTEXT.sub("", body)
        turns.append({"n": int(n), "time": clock, "kind": kind.lower(),
                      "before": _cut(last_agent, agent_limit) if kind == "PERSON" and last_agent else None,
                      "text": _cut(body, person_limit)})
        last_agent = None
    return {"head": head.strip(), "turns": turns, "final": _cut(final.strip(), agent_limit * 2)}


def _check_file(target: Path, round_: int, suffix: str = "json") -> Path:
    return target / (f"check.{suffix}" if round_ == 1 else f"check-{round_}.{suffix}")


def check_rounds(target: Path) -> dict[int, list[str]]:
    """Each check round's sessions, round 1 first."""
    rounds = {}
    for path in [target / "check.json", *sorted(target.glob("check-*.json"))]:
        if path.is_file():
            n = 1 if path.name == "check.json" else int(path.stem.split("-")[1])
            rounds[n] = json.loads(path.read_text(encoding="utf-8"))["sessions"]
    return dict(sorted(rounds.items()))


def _has_person(text: str) -> bool:
    return any(t["kind"] == "person" for t in brief(text)["turns"])


def make_check(n: int = 10, seed: int = 7, target: Path = DEFAULT_DIR, *, round_: int = 1,
               user: str | None = None, out: Path = DEFAULT_OUT, cache: Path = DEFAULT_CACHE,
               progress=None) -> dict:
    """Draw a blind check and write `check.json` and `check.html` (round 1),
    or `check-<round>.json` and `.html`. Round 1 draws from the set's
    interactive sessions; a later round draws fresh ones from the archive and
    adds them, with their digests, to the set."""
    target = target.expanduser()
    set_file = target / "set.json"
    meta = json.loads(set_file.read_text(encoding="utf-8"))
    rows = meta["sessions"]
    key_of = lambda r: f"{r['agent']}-{r['session_id']}"  # noqa: E731
    texts = {key_of(r): (target / "digests" / f"{key_of(r)}.txt").read_text(encoding="utf-8") for r in rows}
    if round_ == 1:
        # Only sessions the person took part in: some marked interactive hold no
        # message from them (another agent started them), so there is nothing to recall.
        eligible = [r for r in rows if r["mode"] == "interactive" and _has_person(texts[key_of(r)])]
        picked = choose(eligible, n, seed)
        without_person = sum(1 for r in rows if r["mode"] == "interactive") - len(eligible)
    else:
        if _check_file(target, round_).is_file():
            raise FileExistsError(f"round {round_} is already drawn: {_check_file(target, round_)}")
        taken = set(texts)
        fresh = [r for r in _session_rows(out, user or meta["user"])
                 if r["mode"] == "interactive" and (r.get("prompts") or 0) > 0 and key_of(r) not in taken]
        picked, without_person = [], 0
        for i, r in enumerate(choose(fresh, n, seed), 1):
            if progress:
                progress(f"digest {i}/{n}: {r['agent']} {r['session_id']}")
            text = digest(load_session(cache, r["agent"], r["user"], r["session_id"]), r)
            if not _has_person(text):
                without_person += 1
                continue
            texts[key_of(r)] = text
            (target / "digests" / f"{key_of(r)}.txt").write_text(text, encoding="utf-8")
            picked.append({**r, "round": round_})
        meta["sessions"] = [*rows, *picked]
        set_file.write_text(json.dumps(meta, indent=1, default=str), encoding="utf-8")
    keys = [key_of(r) for r in picked]
    _check_file(target, round_).write_text(json.dumps(
        {"rubric": RUBRIC_VERSION, "round": round_, "seed": seed, "mode": "interactive",
         "fields": list(CHECK_FIELDS), "sessions": keys}, indent=1), encoding="utf-8")
    cards = [{**r, "digest": texts[k]} for r, k in zip(picked, keys, strict=True)]
    page = _check_file(target, round_, "html")
    page.write_text(check_page(cards, round_), encoding="utf-8")
    return {"sessions": len(keys), "page": str(page),
            "by_agent": dict(Counter(r["agent"] for r in picked)),
            "interactive_in_set": sum(1 for r in rows if r["mode"] == "interactive"),
            "without_person": without_person, "round": round_}


def _radios(name: str, values: list[str], help_text: dict[str, str] | None = None) -> str:
    return "".join(
        f'<label title="{html.escape((help_text or {}).get(v, ""))}"><input type="radio" name="{name}" '
        f'value="{v}">{v}{" — " + html.escape(help_text[v]) if help_text and v in help_text else ""}</label>'
        for v in values)


_OUTCOME_HELP = {"completed": "the asked work was done", "partial": "some of it was done",
                 "abandoned": "you stopped or moved on", "failed": "the agent could not do it"}


def check_page(cards: list[dict], round_: int = 1) -> str:
    """One short card per session and two questions: how it ended, and what
    cost the most time."""
    out = []
    for i, d in enumerate(cards, 1):
        key = f"{d['agent']}-{d['session_id']}"
        b = brief(d["digest"])
        turns = []
        for t in b["turns"]:
            if t["before"]:
                turns.append(f'<p class="agent"><span class="who">agent replied</span><br>{html.escape(t["before"])}</p>')
            who = "you" if t["kind"] == "person" else "interrupted"
            turns.append(f'<p class="person"><span class="who">{who} · {t["time"]}</span><br>{html.escape(t["text"])}</p>')
        when = str(d.get("first_ts") or "")[:16].replace("T", " ")
        facts = (f"{when} · {d.get('active_min') or 0:.0f} active min · {d.get('tool_calls') or 0} tool calls"
                 + (" · committed" if d.get("committed") else "") + (" · pushed" if d.get("pushed") else "")
                 + (" · opened a PR" if d.get("pr_opened") else ""))
        out.append(f"""
<section class="card" data-key="{html.escape(key)}" id="s{i}">
  <header><h2>{i}. {html.escape(d['agent'])} · {html.escape(str(d.get('project') or '?'))}</h2>
  <span class="status"></span></header>
  <div class="cols">
    <div class="brief">
      <p class="facts">{html.escape(facts)}</p>
      {"".join(turns) or '<p class="facts">no messages from you in this session</p>'}
      <p class="end"><span class="who">how it ended: the agent's last message</span><br>{html.escape(b["final"] or "—")}</p>
      <details><summary>Full digest</summary><pre class="digest">{html.escape(d['digest'])}</pre></details>
    </div>
    <form>
      <fieldset class="radios"><legend>How did it end?</legend>{_radios("outcome", OUTCOMES, _OUTCOME_HELP)}</fieldset>
      <label>What cost the most time?<select name="primary_struggle">
        <option value="">choose…</option><option value="none">none: it went smoothly</option>
        {"".join(f'<option value="{s}">{s}: {html.escape(_STRUGGLE_HELP[s])}</option>' for s in STRUGGLES)}
      </select><small>Your best recollection is enough; pick the closest.</small></label>
      <label>Note (optional)<textarea name="note" rows="2"></textarea></label>
    </form>
  </div>
</section>""")
    intro = ("These are sessions you were in. For each, recall how it went: your messages and the agent's last "
             "one are shown; the full digest is there if you need it. Two questions per session. Answers are "
             "saved in this browser as you go. When done, export and run "
             "<code>aif-insights calibrate labels &lt;file&gt;</code>. Private data: keep this page on this machine.")
    suffix = "" if round_ == 1 else f"-{round_}"
    return _page(f"Blind check{' round ' + str(round_) if round_ > 1 else ''} ({RUBRIC_VERSION})", intro, out,
                 [f"{d['agent']}-{d['session_id']}" for d in cards],
                 store=f"aif-check-{RUBRIC_VERSION}{suffix}", complete="v && v.outcome && v.primary_struggle",
                 kind="check", round_=round_)
