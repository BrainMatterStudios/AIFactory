"""Phase A3, step 4: the weekly report.

    aif-insights weekly [--week 2026-W48] [--model claude-opus-5-5] [--facts-only]

Once a week, the week's numbers are gathered from the local tables (no model):
the session and PR KPIs next to the 4 weeks before, the hours the agent waited
for a person (team totals per agent: no one is named, by decision of
2026-11-29), and, from the session reviews, every struggle counted with the
clock time it took. The sessions whose struggles cost the most come with their
review's reasoning as evidence. Raw transcripts are never read here.

One call to Opus through Claude Code (a subscription, no API key) turns those
facts into the report: a summary, what changed and why it probably did, and 3
to 5 proposals. Each proposal is a change to the factory's configuration
(CLAUDE.md, AGENTS.md, a skill, a hook, a setting) that names the KPI it should
move. The model sees only the facts; the numbers in the report are the facts'.

Changes already shipped from earlier proposals (see `changes`) come with
their KPI before and after, so the report can say whether each one helped.

Written under `derived/weekly/`: `<week>.json` (facts and answer), `<week>.md`
and `<week>.html`, plus five random sessions of the week for a person to read
against their digests (the weekly spot check). It is private data: it stays on
this machine.

`findings.json` holds the week's recurring struggles in the collector shape
`{name, verdict, evidence}`. Which struggles count is decided here, from the
numbers, not by the model: a struggle and root cause that cost at least
`FINDING_MIN_MINUTES` minutes this week and was seen in at least
`FINDING_MIN_SESSIONS` sessions over this week and the 4 before. The factory reads the file
through `software_factory.loop.findings` and files or updates one issue per
struggle (`factory observe`, dry run unless `--apply`). Its evidence is counts,
minutes and session keys only: no prompt or transcript text leaves the machine.
"""
from __future__ import annotations

import html
import json
import os
import random
import re
import shutil
import subprocess
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from itertools import pairwise
from pathlib import Path

from aif_insights import assess, calibrate, review
from aif_insights.derive import DEFAULT_OUT, KPI_SQL, PR_KPI_SQL

WEEKLY_MODEL = "claude-opus-5-5"
REPORT_VERSION = "w2"
BASELINE_WEEKS = 4
TOP_SESSIONS = 10
SPOT_CHECK = 5
FINDING_MIN_SESSIONS = 3
FINDING_MIN_MINUTES = 30
GAP_MIN = 10
FINDINGS_FILE = "findings.json"
FACTORY_TARGET = "insights"

#: The KPIs a proposal may name, with the direction that is better.
KPI_NAMES = {
    "correction_loops": "down", "autonomy_span_min": "up", "abandoned_rate": "down",
    "tool_error_rate": "down", "test_loop_rate": "down", "wait_per_active_hour": "down",
    "cost_usd": "down", "cost_per_merged_pr": "down", "first_pass_ci": "up", "rework_rate": "down",
    "attention_min_per_merged_pr": "down", "lead_time_h": "down", "completed_rate": "up",
    "smooth_rate": "up", "struggle_minutes": "down",
}
CHANGE_KINDS = ["claude_md", "agents_md", "skill", "hook", "settings", "dispatcher", "other"]

_NOW = "date_trunc('week', now()) - INTERVAL {weeks} WEEK"
_RANGE = "'{since}'::TIMESTAMPTZ AND {col}::TIMESTAMPTZ < '{until}'::TIMESTAMPTZ"


def _ranged(sql: str, col: str) -> str:
    """A KPI query of `derive` limited to [since, until) instead of the last
    N weeks to now, so any past week can be reported."""
    old = f"{col}::TIMESTAMPTZ >= {_NOW}"
    if old not in sql:
        raise RuntimeError(f"the KPI query no longer filters on {col} the expected way")
    return sql.replace(old, f"{col}::TIMESTAMPTZ >= {_RANGE.format(since='{since}', until='{until}', col=col)}")


SESSION_SQL = _ranged(KPI_SQL, "first_ts")
PR_SQL = _ranged(PR_KPI_SQL, "created_at")

WAIT_SQL = """
SELECT agent,
       strftime(date_trunc('week', first_ts::TIMESTAMPTZ), '%Y-%m-%d') AS week,
       count(*) AS sessions,
       round(sum(wait_min) / 60, 1) AS wait_h,
       round(sum(active_min) / 60, 1) AS active_h
FROM read_parquet('{path}/*/*.parquet', hive_partitioning = true)
WHERE first_ts IS NOT NULL AND kind = 'agent'
  AND first_ts::TIMESTAMPTZ >= '{since}'::TIMESTAMPTZ AND first_ts::TIMESTAMPTZ < '{until}'::TIMESTAMPTZ
GROUP BY ALL
ORDER BY week, agent
"""


# --- the week -----------------------------------------------------------------------

def week_of(label: str | None = None, today: date | None = None) -> tuple[date, str]:
    """The Monday a report covers and its ISO label: `label` ('2026-W48') if
    given, else the last complete week before `today`."""
    if label:
        m = re.fullmatch(r"(\d{4})-W(\d{2})", label.strip())
        if not m:
            raise ValueError(f"week {label!r}: expected the form 2026-W48")
        start = date.fromisocalendar(int(m[1]), int(m[2]), 1)
    else:
        today = today or datetime.now().astimezone().date()
        start = today - timedelta(days=today.weekday() + 7)
    year, week, _ = start.isocalendar()
    return start, f"{year}-W{week:02d}"


# --- the facts ------------------------------------------------------------------------

def _query(sql: str, **fmt) -> list[dict]:
    import duckdb

    cur = duckdb.connect().execute(sql.format(**fmt))
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]


def _compare(rows: list[dict], week: str, keys: tuple[str, ...], skip: set[str]) -> list[dict]:
    """Each group's value this week next to the mean of its earlier weeks."""
    groups: dict[tuple, dict[str, dict]] = defaultdict(dict)
    for r in rows:
        groups[tuple(r[k] for k in keys)][r["week"]] = r
    out = []
    for ident, by_week in sorted(groups.items(), key=lambda kv: str(kv[0])):
        now = by_week.get(week)
        before = [v for w, v in by_week.items() if w < week]
        entry = {**dict(zip(keys, ident, strict=True)), "weeks_before": len(before)}
        for col in (now or before[0]):
            if col in skip or col in keys:
                continue
            vals = [float(v[col]) for v in before if v.get(col) is not None]
            entry[col] = {"this_week": now.get(col) if now else None,
                          "before": round(sum(vals) / len(vals), 3) if vals else None}
        out.append(entry)
    return out


def _clock(text: str) -> dict[int, int]:
    """Line number to minute of the day, from a digest's `[n] HH:MM` lines."""
    return {int(n): int(t[:2]) * 60 + int(t[3:]) for n, t in review._CLOCK.findall(text)}


def _span(struggle: dict) -> tuple[int, int] | None:
    lines = [int(x) for x in struggle.get("turn_range") or [] if isinstance(x, int | float)]
    return (min(lines), max(lines)) if lines else None


def covered_minutes(spans: list[tuple[int, int]], clock: dict[int, int]) -> int:
    """About how many minutes of work the line ranges `spans` cover: the clock
    time between consecutive timed lines inside one range, counting each gap
    of less than `GAP_MIN` minutes. A longer gap is the agent waiting for a
    person (the wait KPI's threshold), not work. Overlapping ranges count once."""
    lines = sorted(clock)
    total = 0
    for a, b in pairwise(lines):
        if any(lo <= a and b <= hi for lo, hi in spans) and (g := (clock[b] - clock[a]) % 1440) < GAP_MIN:
            total += g
    return total


def struggle_minutes(struggle: dict, clock: dict[int, int]) -> int:
    """One struggle's minutes of work by the clock (see `covered_minutes`)."""
    span = _span(struggle)
    return covered_minutes([span], clock) if span and clock else 0


def _week_start(ts: str | None) -> date | None:
    if not ts:
        return None
    try:
        when = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    local = (when if when.tzinfo else when.replace(tzinfo=UTC)).astimezone().date()
    return local - timedelta(days=local.weekday())


def _session_repos(out: Path) -> dict[tuple, list[str]]:
    """(agent, user, session id) -> the repositories its PRs went to. The
    working folder's name is not the repository's, so proposals name these."""
    if not (out / "links.parquet").is_file():
        return {}
    rows = _query("SELECT DISTINCT agent, \"user\", session_id, repo FROM read_parquet('{path}/links.parquet') "
                  "ORDER BY repo", path=out.as_posix())
    found: dict[tuple, list[str]] = defaultdict(list)
    for r in rows:
        found[(r["agent"], r["user"], str(r["session_id"]))].append(r["repo"])
    return found


def _review_facts(out: Path, start: date, label: str, records: list[dict]) -> dict:
    digests = out / "reviews" / "digests"
    repos = _session_repos(out)
    weeks = [start - timedelta(days=7 * i) for i in range(BASELINE_WEEKS, -1, -1)]
    by_week: dict[date, list[dict]] = defaultdict(list)
    for r in records:
        wk = _week_start(r.get("first_ts"))
        if wk in weeks:
            by_week[wk].append(r)
    this = by_week.get(start, [])

    def tally(rs: list[dict], with_minutes: bool) -> dict:
        pairs: dict[tuple[str, str], dict] = defaultdict(lambda: {"count": 0, "sessions": set(), "minutes": 0})
        for r in rs:
            clock = {}
            if with_minutes and (digests / f"{r['key']}.txt").is_file():
                clock = _clock((digests / f"{r['key']}.txt").read_text(encoding="utf-8"))
            for s in r["answer"].get("struggles") or []:
                p = pairs[(s["category"], s["root_cause"])]
                p["count"] += 1
                p["sessions"].add(r["key"])
                p["minutes"] += struggle_minutes(s, clock) if with_minutes else 0
        return pairs

    now_pairs = tally(this, True)
    before = [tally(by_week.get(w, []), False) for w in weeks[:-1]]
    struggles = []
    for (cat, cause), p in sorted(now_pairs.items(), key=lambda kv: (-kv[1]["minutes"], -kv[1]["count"])):
        prior = [len(b[(cat, cause)]["sessions"]) if (cat, cause) in b else 0 for b in before]
        struggles.append({"struggle": cat, "root_cause": cause, "sessions": len(p["sessions"]),
                          "times": p["count"], "minutes": p["minutes"],
                          "sessions_in_window": len(p["sessions"]) + sum(prior),
                          "sessions_per_week_before": round(sum(prior) / len(prior), 1) if prior else None,
                          "example_sessions": sorted(p["sessions"])[:5]})

    def rates(rs: list[dict]) -> dict:
        n = len(rs)
        outcomes = Counter(r["answer"]["outcome"]["status"] for r in rs)
        return {"reviewed": n, "outcomes": dict(outcomes.most_common()),
                "completed_rate": round(outcomes["completed"] / n, 2) if n else None,
                "smooth_rate": round(sum(1 for r in rs if not r["answer"].get("struggles")) / n, 2) if n else None}

    earlier = [r for w in weeks[:-1] for r in by_week.get(w, [])]
    costly = []
    for r in this:
        clock = {}
        if (digests / f"{r['key']}.txt").is_file():
            clock = _clock((digests / f"{r['key']}.txt").read_text(encoding="utf-8"))
        ss = [{"struggle": s["category"], "root_cause": s["root_cause"], "minutes": struggle_minutes(s, clock),
               "description": s["description"], "why_costly": s["why_costly"], "fix_hint": s["fix_hint"]}
              for s in r["answer"].get("struggles") or []]
        if ss:
            costly.append({"session": r["key"], "agent": r.get("agent"),
                           "mode": r.get("mode"), "project": r.get("project"),
                           "repos": repos.get((r.get("agent"), r.get("user"), str(
                               r.get("session_id") or r["key"].removeprefix(f"{r.get('agent')}-"))), []),
                           "outcome": r["answer"]["outcome"]["status"], "task": r["answer"]["task"]["summary"],
                           "struggle_minutes": covered_minutes(
                               [sp for s in r["answer"].get("struggles") or [] if (sp := _span(s))], clock),
                           "struggles": ss,
                           "reasoning": (r["answer"].get("reasoning") or "")[:1200]})
    costly.sort(key=lambda c: (-c["struggle_minutes"], c["session"]))
    keys = sorted(r["key"] for r in this)
    spot = sorted(random.Random(label).sample(keys, min(SPOT_CHECK, len(keys))))
    return {"this_week": rates(this), "weeks_before": {**rates(earlier), "weeks": BASELINE_WEEKS},
            "struggle_minutes": sum(c["struggle_minutes"] for c in costly),
            "struggles": struggles, "costly_sessions": costly[:TOP_SESSIONS], "spot_check": spot}


def gather(out: Path = DEFAULT_OUT, week: str | None = None, today: date | None = None,
           records: list[dict] | None = None, registry: Path | None = None) -> dict:
    """The week's facts, from the session table, the PR links, the reviews and
    the registry of shipped changes (`changes.DEFAULT_REGISTRY` unless given)."""
    from aif_insights import changes

    out = out.expanduser()
    start, label = week_of(week, today)
    table = (out / "sessions").as_posix()
    if not Path(table).is_dir():
        raise FileNotFoundError(f"no session table at {table}: run `aif-insights extract` first")
    since, until = start - timedelta(days=7 * BASELINE_WEEKS), start + timedelta(days=7)
    wk = start.isoformat()
    sessions = _query(SESSION_SQL, path=table, since=since, until=until)
    waits = _query(WAIT_SQL, path=table, since=since, until=until)
    prs = (_query(PR_SQL, path=out.as_posix(), since=since, until=until)
           if (out / "links.parquet").is_file() else [])
    records = review.load(out) if records is None else records
    return {"week": label, "from": wk, "to": (start + timedelta(days=6)).isoformat(),
            "baseline": f"mean of the {BASELINE_WEEKS} weeks before",
            "rubric": assess.PROMPT_VERSION,
            "session_kpis": _compare(sessions, wk, ("agent", "mode"), {"week"}),
            "waiting": _compare(waits, wk, ("agent",), {"week"}),
            "pr_kpis": _compare(prs, wk, ("agent", "mode"), {"week"}),
            "reviews": _review_facts(out, start, label, records),
            "shipped_changes": changes.measure(out, start + timedelta(days=7),
                                               registry=registry or changes.DEFAULT_REGISTRY, records=records)}


# --- the report -----------------------------------------------------------------------

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "changes": {"type": "array", "items": {"type": "object", "properties": {
            "kpi": {"type": "string", "enum": sorted(KPI_NAMES)},
            "who": {"type": "string"},
            "direction": {"type": "string", "enum": ["better", "worse", "no change"]},
            "detail": {"type": "string"},
            "likely_cause": {"type": "string"}},
            "required": ["kpi", "who", "direction", "detail", "likely_cause"], "additionalProperties": False}},
        "proposals": {"type": "array", "items": {"type": "object", "properties": {
            "title": {"type": "string"},
            "change_kind": {"type": "string", "enum": CHANGE_KINDS},
            "change": {"type": "string"},
            "struggle": {"type": "string", "enum": ["none", *calibrate.STRUGGLES]},
            "kpi": {"type": "string", "enum": sorted(KPI_NAMES)},
            "expected": {"type": "string", "enum": ["up", "down"]},
            "evidence_sessions": {"type": "array", "items": {"type": "string"}},
            "why": {"type": "string"}},
            "required": ["title", "change_kind", "change", "struggle", "kpi", "expected",
                         "evidence_sessions", "why"], "additionalProperties": False}},
        "caveats": {"type": "string"},
    },
    "required": ["summary", "changes", "proposals", "caveats"],
    "additionalProperties": False,
}

REPORT_SYSTEM = f"""You write the weekly report of a small software team's AI coding agents (Claude Code
and Codex), from the facts given as JSON. Two developers use the agents; samples are small.

The facts: session KPIs per agent and mode, and PR KPIs, each as this week next to the mean of
the weeks before; hours the agent sat waiting for a person (10 minutes to 8 hours per wait)
against active hours, for the whole team per agent; and the session reviews. Each reviewed session was judged by a
model from its timeline: its outcome and the struggles that cost real time, each with a
category, a root cause and about how many minutes of work it took by the clock (gaps of 10
minutes or more are waiting, not counted). Struggles of one session can overlap, so their
minutes do not add up to the session's; struggle_minutes per session and in total count each
minute once. The costliest sessions come with the review's reasoning and fix hints, and the
repositories their PRs went to (repos); the project is only the working folder's name.
shipped_changes lists configuration changes already made from earlier proposals, each with its
KPI before it shipped and since (value and count) and a verdict computed from the numbers.

Write:
- summary: at most 120 words. What stood out this week, with numbers from the facts.
- changes: the KPIs that moved enough to matter, better or worse, for whom (agent and mode, or
  agent for waiting), with this week's value and the earlier mean, and the likely cause if the
  reviews show one. Leave out movements that small samples explain.
- proposals: 3 to 5 changes to the factory's configuration, most valuable first. Each is a
  concrete edit someone could make today: a rule in CLAUDE.md or AGENTS.md, a skill, a hook, a
  setting, or a dispatcher change, worded as the change itself (the rule's text, the hook's
  trigger and action). Name the struggle it targets, the one KPI it should move from this list:
  {", ".join(sorted(KPI_NAMES))} (struggle_minutes is the reviews' total struggle time), and
  which way. Back it with session keys from the facts (evidence_sessions) and say why it should
  work. Prefer the struggles that cost the most minutes in the most sessions. Do not propose
  more reviews, more measurement or more models; propose changes to how the agents work. Name
  the repository from repos, not the project. Do not propose again a change listed in
  shipped_changes; if one is worse, say so in changes and you may propose replacing it.
- caveats: what the facts cannot show (small samples, the reviews are a model's reading).

Use only numbers and session keys from the facts. Do not invent sessions or values. Plain
language, no jargon, short sentences."""


def _check(answer: dict, facts: dict) -> list[str]:
    """Problems with an answer, against the facts: unknown session keys are
    dropped from the proposals, and too few or too many proposals noted."""
    known = {c["session"] for c in facts["reviews"]["costly_sessions"]}
    known |= {k for s in facts["reviews"]["struggles"] for k in s["example_sessions"]}
    known |= set(facts["reviews"]["spot_check"])
    notes = []
    for p in answer.get("proposals") or []:
        bad = [k for k in p.get("evidence_sessions") or [] if k not in known]
        if bad:
            notes.append(f"proposal {p['title']!r}: dropped {len(bad)} session key(s) not in the facts")
            p["evidence_sessions"] = [k for k in p["evidence_sessions"] if k in known]
    n = len(answer.get("proposals") or [])
    if not 3 <= n <= 5:
        notes.append(f"{n} proposals, not 3 to 5")
    return notes


def findings(facts: dict, answer: dict | None = None) -> list[dict]:
    """The week's recurring struggles in the collector shape. Which count is
    decided from the numbers; the model's proposals are attached by title only."""
    titles = defaultdict(list)
    for p in (answer or {}).get("proposals") or []:
        titles[p["struggle"]].append(p["title"])
    out = []
    for s in facts["reviews"]["struggles"]:
        if s["sessions_in_window"] < FINDING_MIN_SESSIONS or s["minutes"] < FINDING_MIN_MINUTES:
            continue
        out.append({"name": f"agent-struggle:{s['struggle']}/{s['root_cause']}", "verdict": "WARN", "evidence": {
            "struggle": s["struggle"], "root_cause": s["root_cause"], "week": facts["week"],
            "sessions": s["sessions"], "minutes": s["minutes"],
            "sessions_in_5_weeks": s["sessions_in_window"],
            "sessions_per_week_before": s["sessions_per_week_before"],
            "example_sessions": ", ".join(s["example_sessions"]),
            "proposals": "; ".join(titles.get(s["struggle"], [])) or "none this week",
            "see": f"derived/weekly/{facts['week']}.html on the machine that runs aif-insights",
            "fingerprint_on": ["struggle", "root_cause"],
            # once a week: the open issue gets a note each week the struggle recurs
            "note_when_open": True}})
    return out


def _val(v) -> str:
    return "–" if v is None else str(v)


def markdown(doc: dict) -> str:
    f, a = doc["facts"], doc["answer"]
    r = f["reviews"]
    lines = [f"# Weekly report {f['week']} ({f['from']} to {f['to']})", "",
             f"Written {doc['written_at'][:16].replace('T', ' ')} by {doc['model']}. "
             f"{r['this_week']['reviewed']} sessions reviewed this week.", "", a["summary"], "", "## What changed", ""]
    lines += [f"- **{c['kpi']}** ({c['who']}), {c['direction']}: {c['detail']} {c['likely_cause']}".rstrip()
              for c in a["changes"]] or ["- Nothing moved enough to matter."]
    lines += ["", "## Proposals", ""]
    for i, p in enumerate(a["proposals"], 1):
        lines += [f"{i}. **{p['title']}** ({p['change_kind']}; targets {p['struggle']}; "
                  f"{p['kpi']} should go {p['expected']})", f"   {p['change']}", f"   Why: {p['why']}",
                  f"   Sessions: {', '.join(p['evidence_sessions']) or 'none'}", ""]
    lines += ["## Shipped changes", ""]
    shipped = f.get("shipped_changes") or []
    if shipped:
        lines += ["| Change | Repo | KPI | Shipped | Before (n) | Since (n) | Verdict |", "|---|---|---|---|---|---|---|"]
        lines += [f"| {c['title']} | {c['repo']} | {c['kpi']} ({c['better']} is better) | {c['shipped']} | "
                  f"{_val(c['before'])} ({c['before_n']}) | {_val(c['after'])} ({c['after_n']}) | {c['verdict']} |"
                  for c in shipped]
    else:
        lines += ["None registered yet."]
    lines += ["", "## Struggles this week", "", "| Struggle | Root cause | Sessions | Minutes | Sessions a week before |",
              "|---|---|---|---|---|"]
    lines += [f"| {s['struggle']} | {s['root_cause']} | {s['sessions']} | {s['minutes']} | "
              f"{_val(s['sessions_per_week_before'])} |" for s in r["struggles"]] or ["| none | | | | |"]
    lines += ["", "## Spot check", "", "Read these sessions' reasoning against their digests in reviews.html:", ""]
    lines += [f"- {k}" for k in r["spot_check"]] or ["- no sessions reviewed this week"]
    lines += ["", "## Caveats", "", a["caveats"]]
    if doc.get("notes"):
        lines += ["", "## Notes on this run", "", *[f"- {n}" for n in doc["notes"]]]
    return "\n".join(lines) + "\n"


def page(doc: dict) -> str:
    f, a = doc["facts"], doc["answer"]
    r = f["reviews"]
    e = html.escape

    def link(k: str) -> str:
        return f'<a href="../reviews.html#{e(k)}"><code>{e(k)}</code></a>'

    changes = "".join(f"<li><b>{e(c['kpi'])}</b> ({e(c['who'])}), {e(c['direction'])}: {e(c['detail'])} "
                      f"{e(c['likely_cause'])}</li>" for c in a["changes"]) or "<li>Nothing moved enough to matter.</li>"
    proposals = "".join(
        f"<li><b>{e(p['title'])}</b> <span class=\"sub\">{e(p['change_kind'])} · targets {e(p['struggle'])} · "
        f"{e(p['kpi'])} should go {e(p['expected'])}</span><p>{e(p['change'])}</p><p class=\"sub\">Why: {e(p['why'])}</p>"
        f"<p class=\"sub\">Sessions: {', '.join(link(k) for k in p['evidence_sessions']) or 'none'}</p></li>"
        for p in a["proposals"])
    rows = "".join(f"<tr><td>{e(s['struggle'])}</td><td>{e(s['root_cause'])}</td><td class=\"n\">{s['sessions']}</td>"
                   f"<td class=\"n\">{s['minutes']}</td><td class=\"n\">{_val(s['sessions_per_week_before'])}</td></tr>"
                   for s in r["struggles"]) or '<tr><td colspan="5">none</td></tr>'
    shipped = "".join(
        f"<tr><td>{e(c['title'])}</td><td>{e(c['repo'])}</td><td>{e(c['kpi'])} "
        f"<span class=\"sub\">({e(c['better'])} is better)</span></td><td>{e(c['shipped'])}</td>"
        f"<td class=\"n\">{e(_val(c['before']))} ({c['before_n']})</td>"
        f"<td class=\"n\">{e(_val(c['after']))} ({c['after_n']})</td><td>{e(c['verdict'])}</td></tr>"
        for c in f.get("shipped_changes") or []) or '<tr><td colspan="7">None registered yet.</td></tr>'
    spot = "".join(f"<li>{link(k)}</li>" for k in r["spot_check"]) or "<li>no sessions reviewed this week</li>"
    notes = ("<h2>Notes on this run</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in doc["notes"]) + "</ul>"
             if doc.get("notes") else "")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Weekly report {e(f['week'])}</title>
<style>
:root {{ --bg:#fbfbfa; --fg:#1d1d1b; --sub:#6b6b66; --line:#e4e3df; --card:#fff; --link:#2457a6; }}
@media (prefers-color-scheme: dark) {{ :root {{ --bg:#161615; --fg:#ecebe8; --sub:#a09f99; --line:#2e2e2b;
  --card:#1e1e1c; --link:#8fb3ef; }} }}
body {{ background:var(--bg); color:var(--fg); font:15px/1.55 system-ui, sans-serif; margin:0; }}
main {{ max-width:860px; margin:0 auto; padding:24px 16px 64px; }}
h1 {{ font-size:22px; margin:0 0 4px; }} h2 {{ font-size:17px; margin:28px 0 8px; }}
.sub {{ color:var(--sub); font-size:13.5px; }} a {{ color:var(--link); }}
ol li {{ margin:0 0 14px; }} ol p {{ margin:4px 0; }}
table {{ border-collapse:collapse; width:100%; font-size:14px; }}
th, td {{ border-bottom:1px solid var(--line); padding:6px 8px; text-align:left; }}
td.n {{ text-align:right; font-variant-numeric:tabular-nums; }}
code {{ font-size:12.5px; overflow-wrap:anywhere; }}
.wrap {{ overflow-x:auto; }}
</style></head>
<body><main>
<h1>Weekly report {e(f['week'])}</h1>
<p class="sub">{e(f['from'])} to {e(f['to'])} · written {e(doc['written_at'][:16].replace('T', ' '))} by {e(doc['model'])}
· {r['this_week']['reviewed']} sessions reviewed. Numbers come from the session table and the reviews; the
model wrote the words. Private data: keep this page on this machine.</p>
<p>{e(a['summary'])}</p>
<h2>What changed</h2><ul>{changes}</ul>
<h2>Proposals</h2><ol>{proposals}</ol>
<h2>Shipped changes</h2>
<p class="sub">Changes made from earlier proposals, with their KPI over the {BASELINE_WEEKS} weeks before they shipped
and since. The verdict comes from the numbers; small counts can still mislead.</p>
<div class="wrap"><table><thead><tr><th>Change</th><th>Repo</th><th>KPI</th><th>Shipped</th><th>Before (n)</th>
<th>Since (n)</th><th>Verdict</th></tr></thead><tbody>{shipped}</tbody></table></div>
<h2>Struggles this week</h2>
<p class="sub">Every struggle the reviews listed, with about how many minutes of work it took by the clock
(gaps of {GAP_MIN} minutes or more are waiting and left out). Struggles in one session can overlap.</p>
<div class="wrap"><table><thead><tr><th>Struggle</th><th>Root cause</th><th>Sessions</th><th>Minutes</th>
<th>Sessions a week before</th></tr></thead><tbody>{rows}</tbody></table></div>
<h2>Spot check</h2>
<p class="sub">Five random sessions of the week. Read each one's reasoning against its digest; note any misreading.</p>
<ul>{spot}</ul>
<h2>Caveats</h2><p>{e(a['caveats'])}</p>
{notes}
</main></body></html>
"""


def write(out: Path = DEFAULT_OUT, week: str | None = None, *, model: str = WEEKLY_MODEL,
          call: Callable[..., dict] = assess._claude_code_call, today: date | None = None,
          facts_only: bool = False) -> dict:
    """Gather the week's facts, ask the model for the report, and write it.
    `facts_only` writes the facts JSON and the findings without a model call."""
    out = out.expanduser()
    facts = gather(out, week, today)
    folder = out / "weekly"
    folder.mkdir(parents=True, exist_ok=True)
    base = folder / facts["week"]
    if facts_only:
        base.with_suffix(".facts.json").write_text(json.dumps(facts, indent=1, default=str), encoding="utf-8")
        found = findings(facts)
        (folder / FINDINGS_FILE).write_text(json.dumps(found, indent=1), encoding="utf-8")
        return {"week": facts["week"], "facts": str(base.with_suffix(".facts.json")), "findings": len(found)}
    result = call(model, json.dumps(facts, default=str), system=REPORT_SYSTEM, schema=REPORT_SCHEMA, raw=True)
    answer = result["answer"]
    doc = {"version": REPORT_VERSION, "model": model,
           "written_at": datetime.now().astimezone().isoformat(timespec="seconds"),
           "facts": facts, "answer": answer, "notes": _check(answer, facts),
           "list_cost_usd": result.get("list_cost_usd")}
    base.with_suffix(".json").write_text(json.dumps(doc, indent=1, default=str), encoding="utf-8")
    base.with_suffix(".md").write_text(markdown(doc), encoding="utf-8")
    base.with_suffix(".html").write_text(page(doc), encoding="utf-8")
    found = findings(facts, answer)
    (folder / FINDINGS_FILE).write_text(json.dumps(found, indent=1), encoding="utf-8")
    return {"week": facts["week"], "html": str(base.with_suffix(".html")), "md": str(base.with_suffix(".md")),
            "proposals": len(answer.get("proposals") or []), "findings": len(found),
            "notes": doc["notes"], "list_cost_usd": doc["list_cost_usd"]}


def latest(out: Path = DEFAULT_OUT) -> Path | None:
    """The newest written report page, if any."""
    pages = sorted((out.expanduser() / "weekly").glob("*-W*.html"))
    return pages[-1] if pages else None


def due(out: Path = DEFAULT_OUT, today: date | None = None) -> str | None:
    """The last complete week's label if its report is not written yet."""
    _, label = week_of(None, today)
    return None if (out.expanduser() / "weekly" / f"{label}.html").is_file() else label


# --- filing the findings ----------------------------------------------------------------

def factory_config(repo: str) -> dict:
    """The factory settings that read `findings.json` and file to `repo`."""
    return {"factory": {"name": "aif-insights",
                        "source": {"provider": "github", "repo": repo},
                        "observe": {"provider": "null",
                                    "collectors": "software_factory.loop.findings:collectors"},
                        "data": {"provider": "dict"}}}


def file_issues(out: Path = DEFAULT_OUT, repo: str | None = None, *, run=subprocess.run,
                which=shutil.which) -> dict:
    """File the latest report's findings as issues in `repo`, once per report.

    Runs `factory observe --apply` (the factory reads `findings.json` and files
    one issue per finding, or recognises the issue it filed in an earlier week).
    A `<week>.filed` marker records success, so a failed run is retried the
    next day and a filed week is never filed again. Raises on failure."""
    folder = out.expanduser() / "weekly"
    report = latest(out)
    if not repo or report is None:
        return {"status": "off" if not repo else "no report"}
    week = report.stem
    marker = folder / f"{week}.filed"
    if marker.is_file():
        return {"status": "already filed", "week": week}
    found = json.loads((folder / FINDINGS_FILE).read_text(encoding="utf-8"))
    weeks = {f.get("evidence", {}).get("week") for f in found}
    if weeks - {week}:
        raise RuntimeError(f"{FINDINGS_FILE} is for {', '.join(sorted(map(str, weeks)))}, not {week}: "
                           f"rerun `aif-insights weekly --week {week}`")
    exe = which("factory")
    if not exe:
        raise RuntimeError("the `factory` command is not on PATH: install the factory from this repository")
    config = folder / "factory.json"
    config.write_text(json.dumps(factory_config(repo), indent=1), encoding="utf-8")
    proc = run([exe, "-c", str(config), "observe", "--target", FACTORY_TARGET, "--apply"],
               env={**os.environ, "FACTORY_FINDINGS": str(folder / FINDINGS_FILE)},
               capture_output=True, text=True, timeout=600)
    text = (proc.stdout or "") + (proc.stderr or "")
    summary = next((ln for ln in text.splitlines() if ln.startswith("harvest:")), "")
    if proc.returncode not in (0, 1) or not summary or "SKIPPED" in summary:
        raise RuntimeError(f"factory observe exited {proc.returncode}: {text.strip()[-300:]}")
    marker.write_text(summary + "\n", encoding="utf-8")
    return {"status": "filed", "week": week, "repo": repo, "summary": summary}
