"""Phase L3: did a shipped change move its KPI?

    aif-insights changes [--registry PATH]

A person records each configuration change that shipped from a weekly proposal
in a small TOML file on this machine (default `~/.config/aif-insights/changes.toml`):

    [[change]]
    id = "pre-push-checks"                   # short and unique
    title = "Block pushes that fail the known checks"
    repo = "owner/name"                      # or "*" for a change to every repository
    kpi = "first_pass_ci"                    # one of the weekly report's KPI names
    shipped = 2026-12-01                     # the day it took effect
    pr = "owner/name#123"                    # optional
    proposal = "2026-W47 #2"                 # optional: where the idea came from

For each change, the KPI is measured over the `BEFORE_WEEKS` weeks before it
shipped and over the time since, each with the count it rests on:

- PR KPIs (first-pass CI, rework, cost and attention per merged PR, lead time)
  count the PRs opened in the change's repository;
- session KPIs count the agent sessions linked to a PR in that repository;
- review KPIs (completed and smooth rates, struggle minutes per reviewed
  session) count the reviews of those same sessions.

A change whose "after" rests on too little is reported as too early. The result
only reports; it never reverts anything. A person decides, as for every
finding of the analytics.
"""
from __future__ import annotations

import tomllib
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

from aif_insights import review, weekly
from aif_insights.config import DEFAULT_CONFIG
from aif_insights.derive import DEFAULT_OUT, PR_SQL

DEFAULT_REGISTRY = DEFAULT_CONFIG.parent / "changes.toml"
BEFORE_WEEKS = weekly.BASELINE_WEEKS
MIN_AFTER_DAYS = 7
MIN_AFTER_COUNT = 5
SAME_WITHIN = 0.05          # a relative change smaller than this is "about the same"

#: KPI -> (SQL value, SQL count), the same formulas as `derive.KPI_SQL`, pooled over a window.
SESSION_KPIS = {
    "correction_loops": ("round(avg(corrections + interrupts), 2)", "count(*)"),
    "autonomy_span_min": ("round(median(autonomy_span_min), 1)", "count(*)"),
    "abandoned_rate": ("round(avg(abandoned::INT), 2)", "count(*)"),
    "tool_error_rate": ("round(sum(tool_errors) / nullif(sum(tool_calls), 0), 3)", "count(*)"),
    "test_loop_rate": ("round(avg((test_loops > 0)::INT), 3)", "count(*)"),
    "wait_per_active_hour": ("round(sum(wait_min) / nullif(sum(active_min), 0), 2)", "count(*)"),
    "cost_usd": ("round(sum(cost_usd) / {weeks}, 2)", "count(*)"),   # per week: windows differ in length
}
#: The same formulas as `derive.PR_KPI_SQL`.
PR_KPIS = {
    "cost_per_merged_pr": ("round(sum(cost_usd) / nullif(count(merged_at), 0), 2)", "count(merged_at)"),
    "first_pass_ci": ("round(avg(first_ci_green::INT) FILTER (WHERE NOT docs_only), 3)",
                      "count(*) FILTER (WHERE NOT docs_only)"),
    "rework_rate": ("round(avg(rework::INT), 3)", "count(*)"),
    "attention_min_per_merged_pr": ("round(sum(attention_min) / nullif(count(merged_at), 0), 1)",
                                    "count(merged_at)"),
    "lead_time_h": ("round(median(lead_time_h), 1)", "count(*)"),
}
REVIEW_KPIS = ("completed_rate", "smooth_rate", "struggle_minutes")

_LINKED = """EXISTS (SELECT 1 FROM read_parquet('{path}/links.parquet') l
  WHERE l.repo = $repo AND l.agent = s.agent AND l."user" = s."user"
    AND l.session_id = s.session_id::VARCHAR)"""


@dataclass(frozen=True)
class Change:
    id: str
    title: str
    repo: str
    kpi: str
    shipped: date
    pr: str = ""
    proposal: str = ""


def load(path: Path = DEFAULT_REGISTRY) -> list[Change]:
    """The registered changes; none if the file does not exist. A bad entry
    raises, naming it, rather than being skipped."""
    path = path.expanduser()
    if not path.is_file():
        return []
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    changes, seen = [], set()
    for i, raw in enumerate(data.get("change") or [], 1):
        where = f"{path.name}: change {raw.get('id') or i}"
        missing = [k for k in ("id", "title", "repo", "kpi", "shipped") if not raw.get(k)]
        if missing:
            raise ValueError(f"{where}: missing {', '.join(missing)}")
        if raw["kpi"] not in weekly.KPI_NAMES:
            raise ValueError(f"{where}: unknown KPI {raw['kpi']!r}; use one of {', '.join(sorted(weekly.KPI_NAMES))}")
        if not isinstance(raw["shipped"], date) or isinstance(raw["shipped"], datetime):
            raise ValueError(f"{where}: shipped must be a date such as 2026-12-01, without quotes")
        if raw["repo"] != "*" and raw["repo"].count("/") != 1:
            raise ValueError(f"{where}: repo must be owner/name or \"*\"")
        if raw["id"] in seen:
            raise ValueError(f"{where}: the id is used twice")
        seen.add(raw["id"])
        changes.append(Change(id=str(raw["id"]), title=str(raw["title"]), repo=str(raw["repo"]),
                              kpi=str(raw["kpi"]), shipped=raw["shipped"], pr=str(raw.get("pr") or ""),
                              proposal=str(raw.get("proposal") or "")))
    return changes


def _query(sql: str, params: dict) -> dict:
    import duckdb

    cur = duckdb.connect().execute(sql, {k: v for k, v in params.items() if f"${k}" in sql})
    cols = [d[0] for d in cur.description]
    return dict(zip(cols, cur.fetchone(), strict=True))


def _window(col: str, since: date, until: date) -> str:
    return (f"{col}::TIMESTAMPTZ >= '{since.isoformat()}'::TIMESTAMPTZ "
            f"AND {col}::TIMESTAMPTZ < '{until.isoformat()}'::TIMESTAMPTZ")


def _pr_value(out: Path, c: Change, since: date, until: date) -> tuple[float | None, int]:
    value, count = PR_KPIS[c.kpi]
    where = _window("created_at", since, until)
    if c.repo != "*":
        where += " AND repo = $repo"
    row = _query(PR_SQL.format(path=out.as_posix()) + f"SELECT {value} AS v, {count} AS n FROM per_pr WHERE {where}",
                 {"repo": c.repo})
    return row["v"], int(row["n"] or 0)


def _session_where(out: Path, c: Change, since: date, until: date) -> str:
    where = "kind = 'agent' AND first_ts IS NOT NULL AND " + _window("first_ts", since, until)
    return where + (" AND " + _LINKED.format(path=out.as_posix()) if c.repo != "*" else "")


def _session_value(out: Path, c: Change, since: date, until: date) -> tuple[float | None, int]:
    value, count = SESSION_KPIS[c.kpi]
    value = value.format(weeks=round((until - since).days / 7, 3))
    table = f"read_parquet('{(out / 'sessions').as_posix()}/*/*.parquet', hive_partitioning = true)"
    row = _query(f"SELECT {value} AS v, {count} AS n FROM {table} s WHERE {_session_where(out, c, since, until)}",
                 {"repo": c.repo})
    return row["v"], int(row["n"] or 0)


def _linked_sessions(out: Path, c: Change, since: date, until: date) -> set[tuple[str, str, str]]:
    import duckdb

    table = f"read_parquet('{(out / 'sessions').as_posix()}/*/*.parquet', hive_partitioning = true)"
    sql = (f'SELECT agent, "user", session_id::VARCHAR FROM {table} s '
           f"WHERE {_session_where(out, c, since, until)}")
    params = {"repo": c.repo} if c.repo != "*" else {}
    return {tuple(r) for r in duckdb.connect().execute(sql, params).fetchall()}


def _review_value(out: Path, c: Change, since: date, until: date,
                  records: list[dict]) -> tuple[float | None, int]:
    linked = _linked_sessions(out, c, since, until)
    rs = []
    for r in records:
        sid = r.get("session_id") or r["key"].removeprefix(f"{r.get('agent')}-")
        if (r.get("agent"), r.get("user"), str(sid)) in linked:
            rs.append(r)
    n = len(rs)
    if not n:
        return None, 0
    if c.kpi == "completed_rate":
        return round(sum(r["answer"]["outcome"]["status"] == "completed" for r in rs) / n, 2), n
    if c.kpi == "smooth_rate":
        return round(sum(not r["answer"].get("struggles") for r in rs) / n, 2), n
    digests = out / "reviews" / "digests"
    total = 0
    for r in rs:
        f = digests / f"{r['key']}.txt"
        clock = weekly._clock(f.read_text(encoding="utf-8")) if f.is_file() else {}
        total += weekly.covered_minutes([sp for s in r["answer"].get("struggles") or []
                                         if (sp := weekly._span(s))], clock)
    return round(total / n, 1), n


def verdict(kpi: str, before: float | None, after: float | None, after_n: int, after_days: int) -> str:
    """'too early', 'no baseline', 'better', 'worse' or 'about the same'."""
    if after_days < MIN_AFTER_DAYS or after_n < MIN_AFTER_COUNT or after is None:
        return "too early"
    if before is None:
        return "no baseline"
    diff = after - before
    if abs(diff) <= SAME_WITHIN * abs(before) or (before == 0 and diff == 0):
        return "about the same"
    return "better" if (diff > 0) == (weekly.KPI_NAMES[kpi] == "up") else "worse"


def measure(out: Path = DEFAULT_OUT, until: date | None = None, *, registry: Path = DEFAULT_REGISTRY,
            records: list[dict] | None = None) -> list[dict]:
    """Every registered change's KPI before and after it shipped, up to `until`
    (exclusive; default today). Changes that ship on or after `until` are left out."""
    out = out.expanduser()
    until = until or datetime.now().astimezone().date()
    changes = [c for c in load(registry) if c.shipped < until]
    if not changes:
        return []
    has_links = (out / "links.parquet").is_file()
    if records is None and any(c.kpi in REVIEW_KPIS for c in changes):
        records = review.load(out)
    result = []
    for c in changes:
        since = c.shipped - timedelta(days=7 * BEFORE_WEEKS)
        entry = {"id": c.id, "title": c.title, "repo": c.repo, "kpi": c.kpi, "better": weekly.KPI_NAMES[c.kpi],
                 "shipped": c.shipped.isoformat(), "pr": c.pr, "proposal": c.proposal,
                 "after_days": (until - c.shipped).days}
        if c.kpi in PR_KPIS:
            fn = _pr_value
        elif c.kpi in SESSION_KPIS:
            fn = _session_value
        else:
            def fn(o, ch, a, b):
                return _review_value(o, ch, a, b, records or [])
        if (c.kpi in PR_KPIS or c.repo != "*") and not has_links:
            result.append({**entry, "before": None, "before_n": 0, "after": None, "after_n": 0,
                           "verdict": "no data", "note": "no PR links: run `aif-insights github` first"})
            continue
        (b_val, b_n), (a_val, a_n) = fn(out, c, since, c.shipped), fn(out, c, c.shipped, until)
        result.append({**entry, "before": b_val, "before_n": b_n, "after": a_val, "after_n": a_n,
                       "verdict": verdict(c.kpi, b_val, a_val, a_n, entry["after_days"])})
    return result


def table(rows: list[dict]) -> str:
    """A plain-text table of `measure`'s result."""
    if not rows:
        return "no shipped changes registered"
    head = ["change", "repo", "kpi", "shipped", "before (n)", "after (n)", "verdict"]
    cells = [head] + [[r["id"], r["repo"], f"{r['kpi']} ({r['better']} is better)", r["shipped"],
                       f"{weekly._val(r['before'])} ({r['before_n']})", f"{weekly._val(r['after'])} ({r['after_n']})",
                       r["verdict"]] for r in rows]
    widths = [max(len(row[i]) for row in cells) for i in range(len(head))]
    return "\n".join("  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)).rstrip() for row in cells)
