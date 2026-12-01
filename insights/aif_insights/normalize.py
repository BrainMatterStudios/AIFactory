"""One agent-neutral view of an archived transcript part (phase A2).

`parse_part` turns one redacted transcript file, Claude Code or Codex, into a
`Part`: who acted when, which tools ran with what result, which shell commands
ran with what exit code, and the token and cost totals. Message text is kept
only in memory, for the signal rules; nothing here is written out.

Formats were checked against real transcripts on 2026-11-24 (Claude Code and Codex). Both are undocumented and change without notice,
so unknown record types are counted, never dropped silently.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field

from aif_insights.sources import CLAUDE
from aif_insights.summarize import (
    _CLAUDE_KNOWN,
    _CODEX_INJECTED,
    _CODEX_KNOWN,
    INTERRUPT_MARKER,
    _codex_text,
)

#: Output kept per tool call, for the error class and test-summary rules.
_OUTPUT_TAIL = 4000
_TEXT_HEAD = 300
#: Text the harness writes as a user message, which nobody typed.
_CLAUDE_INJECTED = ("This session is being continued from a previous conversation",)
_CODEX_INJECTED_MORE = ("# Chrome tabs",)

#: First match wins, so the specific classes come before `nonzero_exit`.
_ERROR_CLASSES = [
    ("blocked", re.compile(
        r"permission for this .{0,40}denied|requires approval|auto mode classifier|"
        r"hook error|<tool_use_error>blocked|doesn't want to proceed|rejected by (?:the )?user|"
        r"denied by", re.I)),
    ("edit_failed", re.compile(
        r"string to replace not found|file has been modified since|file has not been read|"
        r"found \d+ matches of the string|no changes to make|patch (?:failed|rejected)|"
        r"failed to apply", re.I)),
    ("not_found", re.compile(
        r"no such file|does not exist|command not found|unknown skill|enoent|not found:", re.I)),
    ("os_permission", re.compile(r"operation not permitted|permission denied|eperm|eacces", re.I)),
    ("timeout", re.compile(r"timed out|timeout", re.I)),
]
_EXIT_CODE = re.compile(
    r"^Exit code:? (-?\d+)|Process exited with code (-?\d+)|exit_?code\"?\s*[:=]\s*(-?\d+)",
    re.I | re.M)
#: A test runner at the start of a command segment (after `&&`, `;`, `|`, a
#: subshell, environment assignments, and wrappers such as `npx` or `uv run`).
#: Matching anywhere counted `grep ... tests/` and `cat > x.test.ts` as test runs.
_TEST_RUNNER = re.compile(
    r"^(?:python3?\s+-m\s+(?:pytest|unittest)|pytest|py\.test"
    r"|(?:npm|pnpm|yarn|bun)\s+(?:(?:-s|--silent|run)\s+)*test(?::\S*)?\b"
    r"|vitest|jest|go\s+test|cargo\s+test|mvn\b.*\btest\b|(?:\./)?gradlew?\s+test"
    r"|playwright\s+test|tox\b|nox\b|make\s+(?:test|check)\b|rspec|phpunit|deno\s+test"
    r"|node\s+--test|bun\s+test)", re.I)
_SEGMENT = re.compile(r"&&|\|\||[;|\n()]|\$\(")
_LEAD = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+|(?:time|env|exec|sudo|nice|npx|bunx|pnpm\s+exec"
    r"|pnpm\s+dlx|uv\s+run|poetry\s+run|timeout\s+\S+)\s+)+")


_HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?[^\n]*\n.*?(?:\n\1\b|\Z)", re.S)
_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"")


def segments(command: str) -> list[str]:
    """The commands a shell line runs, each with environment assignments,
    wrappers (`npx`, `uv run`, ...) and a leading path removed. Heredoc bodies
    and quoted strings are data, not commands, so they are dropped first:
    `rg "a|test"`, `echo 'git commit'` or a heredoc script run nothing."""
    command = _QUOTED.sub("''", _HEREDOC.sub("", command))
    out = []
    for raw in _SEGMENT.split(command):
        segment = _LEAD.sub("", raw.strip())
        first, _, rest = segment.partition(" ")
        if "/" in first:  # ./node_modules/.bin/vitest, .venv/bin/pytest
            segment = f"{first.rsplit('/', 1)[1]} {rest}"
        if segment:
            out.append(segment)
    return out


def runs(command: str, pattern: re.Pattern) -> bool:
    """True if some command the line runs starts with `pattern`."""
    return any(pattern.match(segment) for segment in segments(command))


def is_test(command: str) -> bool:
    return runs(command, _TEST_RUNNER)


_RUNNING = re.compile(r"Process running with session ID (\d+)")
_SCRIPT_SESSION = re.compile(r"""["']?session_id["']?\s*:\s*(\d+)""")
#: Commands inside a Codex `exec` script: `cmd: "..."`, `"cmd": '...'`, or a template.
_CODEX_SCRIPT_CMD = re.compile(
    r"""["']?cmd["']?\s*:\s*(?:"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|`([^`]*)`)""")


def _keep(command: Command, text: str) -> str:
    return text[-_OUTPUT_TAIL:] if is_test(command.text) else ""


def error_class(text: str, exit_code: int | None = None) -> str:
    for name, pattern in _ERROR_CLASSES:
        if pattern.search(text):
            return name
    return "nonzero_exit" if exit_code not in (None, 0) else "other"


def _exit_code(text: str) -> int | None:
    m = _EXIT_CODE.search(text)
    if not m:
        return None
    return int(next(g for g in m.groups() if g is not None))


@dataclass
class ToolCall:
    call_id: str
    ts: str | None
    tool: str
    #: None: the transcript doesn't show whether it worked.
    ok: bool | None = None
    error_class: str | None = None


@dataclass
class Command:
    """One shell command. `ok` is None when the transcript has no exit code."""
    ts: str | None
    text: str
    ok: bool | None = None
    exit_code: int | None = None
    output: str = ""
    #: Identity of the execution (tool call or event id plus position), so a
    #: forked Codex thread that repeats its parent's history counts it once.
    source: str = ""


@dataclass
class Human:
    ts: str | None
    kind: str  # "prompt" or "interrupt"
    text: str = ""
    #: The agent's last message before this one ended with a question.
    after_question: bool = False


@dataclass
class Part:
    agent: str
    session_id: str
    part: str
    is_subagent: bool
    #: Codex: the thread that spawned this one. Claude Code subagents are
    #: grouped by session id instead.
    parent_id: str | None = None
    records: int = 0
    bad_lines: int = 0
    unknown_types: Counter = field(default_factory=Counter)
    cwd: str | None = None
    branches: list[str] = field(default_factory=list)
    models: list[str] = field(default_factory=list)
    version: str | None = None
    entrypoint: str | None = None
    #: Timestamp of every record, and of each assistant message.
    timestamps: list[str] = field(default_factory=list)
    agent_turns: list[str] = field(default_factory=list)
    #: When the agent itself did something: its own messages and tool calls,
    #: and tool results. System records (reminders, summaries, compaction
    #: markers) are left out, so they cannot hide a wait.
    activity: list[str] = field(default_factory=list)
    #: When a person woke the agent: (time, "prompt" | "interrupt" | "answer"),
    #: an answer being the reply to the agent's AskUserQuestion.
    wakes: list[tuple[str, str]] = field(default_factory=list)
    humans: list[Human] = field(default_factory=list)
    calls: dict[str, ToolCall] = field(default_factory=dict)
    commands: list[Command] = field(default_factory=list)
    compactions: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost_usd: float | None = None
    #: The repository the session ran in (owner/name), when the agent records
    #: its remote: Codex does, in `session_meta.git.repository_url`.
    repo: str | None = None
    #: PRs the session opened or worked on: (owner/repo, PR number, timestamp).
    #: Claude Code writes `pr-link` records; for Codex, the URL a successful
    #: `gh pr create` printed.
    pr_links: list[tuple[str, int, str | None]] = field(default_factory=list)
    #: Only with `parse_part(..., timeline=True)`, for session digests: what
    #: the agent said and which tools it pointed where, in order, as
    #: (timestamp, "say" | "tool", tool name or "", text or target).
    timeline: list[tuple[str | None, str, str, str]] | None = None


def _add(items: list[str], value) -> None:
    if isinstance(value, str) and value and value not in items:
        items.append(value)


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


_GITHUB_REMOTE = re.compile(r"github\.com[:/]([\w.-]+)/([\w.-]+?)(?:\.git)?/?$")
_PR_URL = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/pull/(\d+)")
_PR_CREATE = re.compile(r"\bgh\s+pr\s+create\b")


def github_repo(url) -> str | None:
    """`owner/name` of a GitHub remote URL (https or ssh), else None."""
    m = _GITHUB_REMOTE.search(url.strip()) if isinstance(url, str) else None
    return f"{m.group(1)}/{m.group(2)}" if m else None


def _add_link(p: Part, repo: str, number: int, ts: str | None) -> None:
    if all((repo, number) != seen[:2] for seen in p.pr_links):
        p.pr_links.append((repo, number, ts))


def _codex_created_pr(p: Part, commands: Iterable[str], output: str, ts: str | None) -> None:
    """A `gh pr create` that printed a PR URL opened that PR. The URL is the
    last one printed: `gh` ends with it, after any links in its own output."""
    if any(_PR_CREATE.search(c) for c in commands):
        found = _PR_URL.findall(output)
        if found:
            repo, number = found[-1]
            _add_link(p, repo, int(number), ts)


def _block_text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b.get("text", "") for b in content
                         if isinstance(b, dict) and isinstance(b.get("text"), str))
    return ""


#: With a timeline, prompts and agent messages are kept this long.
_TIMELINE_TEXT = 2000
#: Tool input fields that say what a tool call pointed at, in order of preference.
_TARGET_KEYS = ("file_path", "notebook_path", "path", "pattern", "url", "query", "description",
                "prompt", "skill", "subagent_type")
_PATCH_FILE = re.compile(r"^\*\*\* (?:Update|Add|Delete) File: (.+)$", re.M)


def parse_part(agent: str, session_id: str, part: str, lines: Iterable[str],
               timeline: bool = False) -> Part:
    p = Part(agent=agent, session_id=session_id, part=part, is_subagent=part != "session",
             timeline=[] if timeline else None)
    state: dict = {"seen": set(), "ce_commands": [], "script_calls": set(), "compacted": 0,
                   "ctx_compactions": 0, "text_head": _TIMELINE_TEXT if timeline else _TEXT_HEAD}
    for line in lines:
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            p.bad_lines += 1
            continue
        if not isinstance(record, dict):
            p.bad_lines += 1
            continue
        p.records += 1
        ts = record.get("timestamp") if isinstance(record.get("timestamp"), str) else None
        if ts:
            p.timestamps.append(ts)
        if agent == CLAUDE:
            _claude(p, record, ts, state)
        else:
            _codex(p, record, ts, state)
    if agent != CLAUDE:
        if state["ce_commands"]:
            p.commands = _reconcile(p, state)
        p.compactions = max(state["compacted"], state["ctx_compactions"])
    p.timestamps.sort()
    p.activity.sort()
    return p


# --- Claude Code -----------------------------------------------------------

def _claude(p: Part, r: dict, ts: str | None, state: dict) -> None:
    kind = r.get("type")
    if kind == "pr-link":
        # Written by Claude Code when the session opens or works on a PR.
        repo, number = r.get("prRepository"), r.get("prNumber")
        if isinstance(repo, str) and "/" in repo and isinstance(number, int):
            _add_link(p, repo, number, ts)
        return
    if not isinstance(kind, str) or kind not in _CLAUDE_KNOWN:
        p.unknown_types[str(kind)] += 1
    if p.cwd is None and isinstance(r.get("cwd"), str):
        p.cwd = r["cwd"]
    _add(p.branches, r.get("gitBranch"))
    if p.version is None and isinstance(r.get("version"), str):
        p.version = r["version"]
    if p.entrypoint is None and isinstance(r.get("entrypoint"), str):
        p.entrypoint = r["entrypoint"]

    if kind == "system" and r.get("subtype") == "compact_boundary":
        p.compactions += 1
    elif kind == "cost-state" and isinstance(r.get("totalCostUSD"), (int, float)):
        p.cost_usd = float(r["totalCostUSD"])
    elif kind == "assistant":
        message = _dict(r.get("message"))
        model = message.get("model")
        if ts and model != "<synthetic>":  # a synthetic record is an API error notice, not the agent
            p.activity.append(ts)
        if model != "<synthetic>":
            _add(p.models, model)
        for block in message.get("content") or []:
            if isinstance(block, dict) and block.get("type") == "text":
                state["asked"] = str(block.get("text") or "").rstrip().endswith("?")
                _note(p, ts, "say", "", str(block.get("text") or ""))
            if isinstance(block, dict) and block.get("type") == "tool_use":
                state["asked"] = block.get("name") == "AskUserQuestion"
                call_id = str(block.get("id") or f"anon-{len(p.calls)}")
                p.calls[call_id] = ToolCall(call_id, ts, str(block.get("name")))
                if block.get("name") != "Bash":  # shell commands are kept as commands
                    _note(p, ts, "tool", str(block.get("name")), _target(_dict(block.get("input"))))
                command = _dict(block.get("input")).get("command")
                if block.get("name") == "Bash" and isinstance(command, str):
                    p.commands.append(Command(ts, command, source=call_id))
                    state[f"cmd:{call_id}"] = p.commands[-1]
        message_id = message.get("id")
        # One API message is written as one record per content block.
        if isinstance(message_id, str) and message_id not in state["seen"]:
            state["seen"].add(message_id)
            if ts:
                p.agent_turns.append(ts)
            usage = _dict(message.get("usage"))
            p.input_tokens += int(usage.get("input_tokens") or 0)
            p.output_tokens += int(usage.get("output_tokens") or 0)
            p.cache_read_tokens += int(usage.get("cache_read_input_tokens") or 0)
            p.cache_write_tokens += int(usage.get("cache_creation_input_tokens") or 0)
    elif kind == "user" and not r.get("isMeta"):
        content = _dict(r.get("message")).get("content")
        results = [b for b in content if isinstance(b, dict) and b.get("type") == "tool_result"] \
            if isinstance(content, list) else []
        for block in results:
            _claude_result(p, block, state, ts)
        if not results and not p.is_subagent:
            _claude_human(p, ts, _block_text(content), state.get("asked", False), state)


def _claude_result(p: Part, block: dict, state: dict, ts: str | None = None) -> None:
    call_id = str(block.get("tool_use_id"))
    text = _block_text(block.get("content"))
    failed = bool(block.get("is_error"))
    code = _exit_code(text) if failed else 0
    call = p.calls.get(call_id)
    if call is not None:
        call.ok = not failed
        call.error_class = error_class(text, code) if failed else None
    if ts:
        if call is not None and call.tool == "AskUserQuestion" and not p.is_subagent:
            p.wakes.append((ts, "answer"))
        p.activity.append(ts)
    command = state.get(f"cmd:{call_id}")
    if command is not None:
        command.ok = not failed
        command.exit_code = code if code is not None else (1 if failed else 0)
        command.output = _keep(command, text)


def _claude_human(p: Part, ts: str | None, text: str, asked: bool, state: dict) -> None:
    stripped = text.lstrip()
    if INTERRUPT_MARKER in text:
        p.humans.append(Human(ts, "interrupt"))
        if ts:
            p.wakes.append((ts, "interrupt"))
    elif stripped.startswith(_CLAUDE_INJECTED):
        return
    elif stripped.startswith(("<command-name>", "<command-message>")) or (
            stripped and not stripped.startswith("<")):
        # Other "<...>" messages are injected by the harness (task
        # notifications, command output, reminders), not typed.
        p.humans.append(Human(ts, "prompt", stripped[:state["text_head"]], after_question=asked))
        if ts:
            p.wakes.append((ts, "prompt"))


# --- Codex -----------------------------------------------------------------

def _codex(p: Part, r: dict, ts: str | None, state: dict) -> None:
    kind = r.get("type")
    if not isinstance(kind, str) or kind not in _CODEX_KNOWN:
        p.unknown_types[str(kind)] += 1
    payload = _dict(r.get("payload"))
    if kind == "compacted":
        state["compacted"] += 1
    elif kind == "session_meta" and not state.get("meta"):
        # A forked or multi-agent file repeats this record; the first is its own.
        state["meta"] = True
        p.cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
        _add(p.branches, _dict(payload.get("git")).get("branch"))
        p.repo = github_repo(_dict(payload.get("git")).get("repository_url"))
        p.version = payload.get("cli_version") if isinstance(payload.get("cli_version"), str) else None
        p.entrypoint = payload.get("originator") if isinstance(payload.get("originator"), str) else None
        parent = payload.get("parent_thread_id")
        if isinstance(parent, str) and parent:
            p.parent_id = parent
            p.is_subagent = True
    elif kind == "turn_context":
        _add(p.models, payload.get("model"))
    elif kind == "response_item":
        _codex_item(p, payload, ts, state)
    elif kind == "event_msg":
        _codex_event(p, payload, ts, state)


def _codex_item(p: Part, item: dict, ts: str | None, state: dict) -> None:
    kind = item.get("type")
    if kind in ("function_call", "custom_tool_call", "local_shell_call"):
        call_id = str(item.get("call_id") or item.get("id") or f"anon-{len(p.calls)}")
        name = str(item.get("name") or kind)
        p.calls[call_id] = ToolCall(call_id, ts, name)
        state["asked"] = False
        if ts:
            p.activity.append(ts)
        if p.timeline is not None and not _codex_commands(name, item):
            _note(p, ts, "tool", name, _codex_target(item))
        if name == "exec":
            state["script_calls"].add(call_id)
        for i, text in enumerate(_codex_commands(name, item)):
            p.commands.append(Command(ts, text, source=f"{call_id}#{i}"))
            state.setdefault(f"cmds:{call_id}", []).append(p.commands[-1])
        polled = _codex_polled_sessions(name, item)
        if polled:
            state[f"polls:{call_id}"] = polled
    elif kind in ("function_call_output", "custom_tool_call_output"):
        call_id = str(item.get("call_id"))
        if ts:
            p.activity.append(ts)
        output = item.get("output")
        text = _block_text(output) if isinstance(output, list) else str(output or "")
        code = _exit_code(text)
        script_failed = text.lstrip().startswith("Script failed")
        call = p.calls.get(call_id)
        if call is not None and (code is not None or script_failed):
            call.ok = code == 0 and not script_failed
            call.error_class = None if call.ok else error_class(text, code)
        elif call is not None:
            call.ok = True  # the tool returned; whether a command inside it worked is unknown
        commands = state.get(f"cmds:{call_id}", [])
        if not code:      # finished without a failing exit code
            _codex_created_pr(p, (c.text for c in commands), text, ts)
        if len(commands) == 1:
            commands[0].output = _keep(commands[0], text)
            if code is not None:
                commands[0].exit_code, commands[0].ok = code, code == 0
        # Several commands in one script print one combined output; which
        # result belongs to which is unknown, so none of them gets it.
        # A long command returns a session id and finishes in a later
        # `write_stdin` poll, under another call id: carry the result back.
        running = _RUNNING.search(text)
        if running and len(commands) == 1 and code is None:
            state[f"bg:{running.group(1)}"] = commands[0]
        polled = state.get(f"polls:{call_id}", [])
        if len(polled) == 1 and (command := state.get(f"bg:{polled[0]}")) is not None:
            command.output = _keep(command, command.output + "\n" + text)
            if code is not None:
                command.exit_code, command.ok = code, code == 0
    elif kind == "message" and item.get("role") == "user" and not p.is_subagent:
        text = _codex_text(item).lstrip()
        if text and not text.startswith((*_CODEX_INJECTED, *_CODEX_INJECTED_MORE)):
            p.humans.append(Human(ts, "prompt", text[:state["text_head"]],
                                  after_question=state.get("asked", False)))
            if ts:
                p.wakes.append((ts, "prompt"))
    elif kind == "message" and item.get("role") == "assistant":
        state["asked"] = _block_text(item.get("content")).rstrip().endswith("?")
        _note(p, ts, "say", "", _block_text(item.get("content")))
        if ts:
            p.agent_turns.append(ts)
            p.activity.append(ts)


def _note(p: Part, ts: str | None, kind: str, tool: str, text: str) -> None:
    if p.timeline is not None and (text.strip() or kind == "tool"):
        p.timeline.append((ts, kind, tool, text.strip()[:_TIMELINE_TEXT]))


def _target(args: dict) -> str:
    """What a tool call pointed at: a file, pattern, URL or short description."""
    for key in _TARGET_KEYS:
        value = args.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().split("\n")[0][:160]
    return ""


def _codex_target(item: dict) -> str:
    raw = item.get("input") if isinstance(item.get("input"), str) else item.get("arguments")
    if not isinstance(raw, str):
        return ""
    files = _PATCH_FILE.findall(raw)
    if files:
        return ", ".join(f.strip() for f in files)[:160]
    try:
        return _target(_dict(json.loads(raw)))
    except json.JSONDecodeError:
        return raw.strip().split("\n")[0][:160]


def _js_string(double: str, single: str, template: str) -> str:
    """The value of a JavaScript string literal from its source spelling, so
    `"cd x\\npytest"` becomes two lines. Template literals are taken as written."""
    if template:
        return template
    body = double or single.replace("\\'", "'").replace('"', '\\"')
    try:
        return json.loads(f'"{body}"')
    except json.JSONDecodeError:
        return body


def _reconcile(p: Part, state: dict) -> list[Command]:
    """Merge Codex CommandExecution events, which carry real exit codes, with
    the commands read from tool calls. An event for a direct call has that
    call's id and replaces it. Other events are commands run inside `exec`
    scripts; when there are any, they replace the commands guessed from script
    text. Commands with no event are kept."""
    events = state["ce_commands"]
    event_ids = {c.source.removeprefix("ce:") for c in events}
    nested = any(i not in p.calls for i in event_ids)
    kept = [c for c in p.commands
            if c.source.split("#")[0] not in event_ids
            and not (nested and c.source.split("#")[0] in state["script_calls"])]
    return sorted(kept + events, key=lambda c: c.ts or "")


def _codex_polled_sessions(name: str, item: dict) -> list[str]:
    """Session ids a `write_stdin` call (direct, or inside a script) polls."""
    if name == "write_stdin":
        try:
            sid = _dict(json.loads(item.get("arguments") or "{}")).get("session_id")
        except json.JSONDecodeError:
            return []
        return [str(sid)] if sid is not None else []
    if name == "exec" and isinstance(item.get("input"), str) and "write_stdin" in item["input"]:
        return sorted(set(_SCRIPT_SESSION.findall(item["input"])))
    return []


def _codex_commands(name: str, item: dict) -> list[str]:
    if item.get("type") == "local_shell_call":
        command = _dict(item.get("action")).get("command")
        return [" ".join(command)] if isinstance(command, list) else []
    if name == "exec" and isinstance(item.get("input"), str):
        found = _CODEX_SCRIPT_CMD.findall(item["input"])
        return [_js_string(*groups) for groups in found if any(groups)]
    if name in ("exec_command", "shell", "shell_command", "container.exec"):
        try:
            args = json.loads(item.get("arguments") or "{}")
        except json.JSONDecodeError:
            return []
        command = _dict(args).get("cmd", _dict(args).get("command"))
        if isinstance(command, list):
            command = " ".join(str(c) for c in command)
        return [command] if isinstance(command, str) and command else []
    return []


def _codex_event(p: Part, event: dict, ts: str | None, state: dict) -> None:
    kind = event.get("type")
    if kind == "turn_aborted" and not p.is_subagent:
        p.humans.append(Human(ts, "interrupt"))
        if ts:
            p.wakes.append((ts, "interrupt"))
    elif kind == "token_count":
        total = _dict(_dict(event.get("info")).get("total_token_usage"))
        if total:
            # Cumulative: keep the latest. Codex counts cached input inside
            # input_tokens; subtract it to match Claude Code's accounting.
            cached = int(total.get("cached_input_tokens") or 0)
            p.input_tokens = max(int(total.get("input_tokens") or 0) - cached, 0)
            p.output_tokens = int(total.get("output_tokens") or 0)
            p.cache_read_tokens = cached
            p.cache_write_tokens = int(total.get("cache_write_input_tokens") or 0)
    elif kind == "item_completed":
        item = _dict(event.get("item"))
        if item.get("type") == "ContextCompaction":
            state["ctx_compactions"] += 1
        elif item.get("type") == "CommandExecution":
            command = item.get("command")
            if isinstance(command, list):
                # ["/bin/zsh", "-lc", "pytest -q"]: the script is the last part.
                command = command[-1] if len(command) >= 3 and command[1] in ("-lc", "-c") \
                    else " ".join(str(c) for c in command)
            code = item.get("exit_code")
            if isinstance(command, str):
                entry = Command(ts, command, ok=code == 0 if isinstance(code, int) else None,
                                exit_code=code if isinstance(code, int) else None,
                                source=f"ce:{item.get('id')}" if item.get("id") else "")
                output = str(item.get("aggregated_output") or "")
                entry.output = _keep(entry, output)
                if code == 0:
                    _codex_created_pr(p, [command], output, ts)
                state["ce_commands"].append(entry)
