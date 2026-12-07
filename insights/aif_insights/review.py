"""Phase A3, step 3: the rubric on every agent session, with its reasoning.

    aif-insights review [--model M] [--workers 3] [--limit N] [--user NAME] [--long-only]
    aif-insights review --page-only [--html PATH]
    aif-insights review --consistency

Each agent session (batch calls and empty sessions left out) is turned into
its digest and assessed by one model with the current rubric, through Claude
Code (a subscription, no API key). The answer says what the person wanted,
what happened, the outcome, the struggles that cost real time, their root
causes and a fix hint, and the reasoning behind each, citing timeline lines.

The model's judgement is the measure here, by decision: the blind check showed
a person's memory of a session and the transcript answer different questions,
while two strong models agree with each other (see `assess.CONSISTENCY_*`).
The reasoning is there so any judgement can be checked against the digest.

Everyone's sessions in the archive are judged (both developers agreed on
2026-11-28); `--user` narrows a run to one person. A full run removes answers
for sessions that no longer qualify.

A session too long for one digest (about 15% of them) is read in parts
rather than losing its middle: a call per part writes notes (what happened,
the struggles, with line numbers counted across the whole session), and a last
call judges the session from its opening, those notes and its closing, with
the same rubric, made by Opus (see `assess.long_judge`).
`review --model claude-opus-5-5 --long-only --limit 10` and
then `review --consistency` check that path against the two-model baseline.

A session is assessed again only when its digest changed (it went on) or the
rubric changed. Answers are kept as one JSON file per session under
`derived/reviews/rubric=<version>/<model>/`, beside the digest they judged,
and gathered into `derived/reviews.parquet` for the KPIs. All of it is private
(it quotes prompts and agent messages): it stays on this machine.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import tempfile
from collections import Counter
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from aif_insights import assess, calibrate
from aif_insights.derive import DEFAULT_CACHE, DEFAULT_OUT

SESSION_COLUMNS = ["agent", "user", "session_id", "mode", "project", "first_ts", "active_min",
                   "tool_calls", "pr_opened"]


def _folder(out: Path, model: str, rubric: str = assess.PROMPT_VERSION) -> Path:
    return out / "reviews" / f"rubric={rubric}" / model


def candidates(out: Path = DEFAULT_OUT, user: str | None = None) -> list[dict]:
    """Agent sessions worth judging, newest first."""
    import duckdb

    table = (out.expanduser() / "sessions").as_posix()
    if not Path(table).is_dir():
        raise FileNotFoundError(f"no session table at {table}: run `aif-insights extract` first")
    where = "kind = 'agent' AND has_main AND NOT (prompts = 0 AND tool_calls = 0)"
    params: list = []
    if user:
        where += ' AND "user" = ?'
        params.append(user)
    cur = duckdb.connect().execute(
        f"SELECT agent, \"user\", session_id::VARCHAR AS session_id, mode, project, "
        f"first_ts::VARCHAR AS first_ts, active_min, tool_calls, pr_opened "
        f"FROM read_parquet('{table}/*/*.parquet', hive_partitioning = true) WHERE {where} "
        f"ORDER BY first_ts DESC NULLS LAST", params)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]


def _key(row: dict) -> str:
    return f"{row['agent']}-{row['session_id']}"


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def trivial(row: dict, text: str) -> bool:
    """Nothing to judge: no tool call, and the person only typed slash
    commands (a session that was just `/clear`, say)."""
    if row.get("tool_calls"):
        return False
    said = [t["text"].strip() for t in calibrate.brief(text)["turns"] if t["kind"] == "person"]
    return all(m.startswith(("/", "<command-name>")) for m in said)


_CLOCK = re.compile(r"^\[(\d+)\] (\d\d:\d\d) ", re.M)


def _judge(model: str, info: dict, call: Callable[..., dict], notes: list[dict] | None = None) -> dict:
    """One session's answer. A session that fits is judged from its digest in
    one call. A long one is read in parts: a call per part writes notes, and a
    last call judges the whole from the opening, the notes and the closing;
    that call goes to `assess.long_judge(model)`. `notes` from an earlier
    review of the same digest are reused."""
    if not info["parts"]:
        return call(model, info["digest"])
    used = []
    if notes is None:
        notes = _notes(model, info, call, used)
    clock = {int(n): t for n, t in _CLOCK.findall(info["digest"])}
    judge = assess.long_judge(model)
    final = call(judge, assess.judge_input(info["opening"], notes, info["closing"], clock), raw=True)
    final["answer"]["struggles"] = (final["answer"].get("struggles") or [])[:assess.LONG_STRUGGLES]
    used.append(final)
    cost = [r.get("list_cost_usd") for r in used]
    return {**final, "parts": len(notes), "part_notes": notes, "judge": assess.PARTS_JUDGE, "judge_model": judge,
            "input_tokens": sum(int(r.get("input_tokens") or 0) for r in used),
            "output_tokens": sum(int(r.get("output_tokens") or 0) for r in used),
            "list_cost_usd": round(sum(cost), 6) if all(c is not None for c in cost) else None}


def _notes(model: str, info: dict, call: Callable[..., dict], used: list[dict]) -> list[dict]:
    notes = []
    for n, part in enumerate(info["parts"], 1):
        result = call(model, f"Digest part {n} of {len(info['parts'])}:\n\n{part}",
                      system=assess.NOTES_SYSTEM, schema=assess.NOTES_SCHEMA, raw=True)
        span = re.search(r"TIMELINE PART \d+ OF \d+: (lines \d+-\d+)", part)
        notes.append({"lines": span.group(1) if span else "", **result["answer"]})
        used.append(result)
    return notes


def review(out: Path = DEFAULT_OUT, cache: Path = DEFAULT_CACHE, *, model: str = assess.DEFAULT_MODEL,
           workers: int = 3, limit: int | None = None, user: str | None = None, long_only: bool = False,
           call: Callable[..., dict] = assess._claude_code_call,
           progress: Callable[[str], None] | None = None) -> dict:
    """Assess every session that has no answer for this rubric and model, or
    whose digest changed since. `limit` caps the sessions judged (newest
    first); `long_only` keeps to sessions read in parts (for a consistency
    check of that path with a second model)."""
    out, cache = out.expanduser(), cache.expanduser()
    folder = _folder(out, model)
    digests = out / "reviews" / "digests"
    folder.mkdir(parents=True, exist_ok=True)
    digests.mkdir(parents=True, exist_ok=True)
    rows = candidates(out, user)
    # A full run drops answers (and digests) for sessions that no longer
    # qualify; a run narrowed to one person leaves the others alone.
    removed = 0
    if user is None:
        in_scope = {_key(r) for r in rows}
        for path in [*folder.glob("*.json"), *digests.glob("*.txt")]:
            if path.stem not in in_scope:
                path.unlink()
                removed += path.suffix == ".json"
    todo, skipped, broken, empty = [], 0, [], 0
    for i, row in enumerate(rows, 1):
        if limit is not None and len(todo) >= limit:
            break
        if progress and i % 50 == 0:
            progress(f"digests: {i}/{len(rows)}")
        try:
            info = calibrate.read_in_parts(calibrate.load_session(cache, row["agent"], row["user"],
                                                                  row["session_id"]), row)
        except Exception as exc:  # a session that cannot be read is reported, not fatal
            broken.append(f"{_key(row)}: {type(exc).__name__}: {exc}")
            continue
        text = info["digest"]
        if long_only and not info["parts"]:
            continue
        answer_file = folder / f"{_key(row)}.json"
        if trivial(row, text):
            empty += 1
            answer_file.unlink(missing_ok=True)
            (digests / f"{_key(row)}.txt").unlink(missing_ok=True)
            continue
        sha = _sha(text)
        before = json.loads(answer_file.read_text(encoding="utf-8")) if answer_file.is_file() else {}
        notes = None
        if before.get("digest_sha") == sha:
            if not info["parts"] or (before.get("judge") == assess.PARTS_JUDGE
                                     and before.get("judge_model", model) == assess.long_judge(model)):
                skipped += 1
                continue
            notes = before.get("part_notes")  # same digest, newer judgement: keep the notes
        todo.append((row, info, sha, notes))

    failed: list[str] = []

    def one(job):
        row, info, sha, notes = job
        try:
            return row, info["digest"], sha, _judge(model, info, call, notes), None
        except Exception as exc:  # reported; a rerun retries it
            return row, info["digest"], sha, None, f"{type(exc).__name__}: {exc}"

    parts_of = {_key(r): len(i["parts"]) for r, i, _, _ in todo}
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for row, text, sha, result, error in pool.map(one, todo):
            done += 1
            key = _key(row)
            if error:
                failed.append(f"{key}: {error}")
            else:
                (digests / f"{key}.txt").write_text(text, encoding="utf-8")
                record = {**{c: row.get(c) for c in SESSION_COLUMNS}, "key": key,
                          "rubric": assess.PROMPT_VERSION, "model": model, "digest_sha": sha,
                          "assessed_at": datetime.now(UTC).isoformat(timespec="seconds"), **result}
                (folder / f"{key}.json").write_text(json.dumps(record, indent=1, default=str),
                                                    encoding="utf-8")
            if progress:
                parts = parts_of.get(key, 0)
                progress(f"{done}/{len(todo)} {key}: {'failed' if error else 'ok'}"
                         + (f" (read in {parts} parts)" if parts else ""))
    # The table and KPIs come from the main model; a second model's answers
    # (for the consistency check) are kept beside it, not in the table.
    table = build_table(out, model) if model == assess.DEFAULT_MODEL else None
    return {"sessions": len(rows), "assessed": done - len(failed), "unchanged": skipped, "trivial": empty,
            "in_parts": sum(1 for _, i, _, _ in todo if i["parts"]),
            "removed": removed, "user": user,
            "failed": failed, "unreadable": broken, "table": str(table) if table else None,
            "model": model, "rubric": assess.PROMPT_VERSION}


def _table_keys(out: Path) -> set[str] | None:
    """The `agent-session_id` keys in the session table, or None without one."""
    table = out / "sessions"
    if not any(table.glob("*/*.parquet")):
        return None
    import duckdb

    rows = duckdb.connect().execute(
        f"SELECT DISTINCT agent || '-' || session_id::VARCHAR "
        f"FROM read_parquet('{table.as_posix()}/*/*.parquet', hive_partitioning = true)").fetchall()
    return {r[0] for r in rows}


def load(out: Path = DEFAULT_OUT, model: str = assess.DEFAULT_MODEL,
         rubric: str = assess.PROMPT_VERSION) -> list[dict]:
    """The stored reviews of sessions still in the session table. A review of a
    session the table no longer holds (its folder was put in `exclude_cwd`
    after it was reviewed) stays on disk but no longer counts anywhere."""
    out = out.expanduser()
    folder = _folder(out, model, rubric)
    if not folder.is_dir():
        return []
    records = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(folder.glob("*.json"))]
    keys = _table_keys(out)
    return records if keys is None else [r for r in records if r.get("key", "") in keys]


def flat(record: dict) -> dict:
    """One table row per assessed session."""
    a = record["answer"]
    struggles = a.get("struggles") or []
    first = struggles[0] if struggles else {}
    return {**{c: record.get(c) for c in SESSION_COLUMNS}, "rubric": record["rubric"],
            "model": record["model"], "assessed_at": record["assessed_at"],
            "task_kind": a["task"]["kind"], "task_summary": a["task"]["summary"],
            "outcome": a["outcome"]["status"], "smooth": not struggles,
            "primary_struggle": first.get("category", "none"), "root_cause": first.get("root_cause"),
            "fix_hint": first.get("fix_hint"), "struggles": json.dumps(struggles),
            "corrections_justified": a.get("human_corrections_justified"),
            "confidence": a.get("confidence"), "reasoning": a.get("reasoning", ""),
            "parts": int(record.get("parts") or 1), "judge_model": record.get("judge_model") or record["model"]}


def consistency(out: Path = DEFAULT_OUT, pair: tuple[str, str] = assess.CONSISTENCY_PAIR,
                long_only: bool = True) -> dict:
    """How often the two models of `pair` agree on the sessions both reviewed
    (by default only those read in parts), against the calibration baseline.
    A session read in parts is judged by Opus in both runs, from each model's
    notes, so for those this measures how much the verdict depends on the
    notes."""
    a, b = ({r["key"]: r for r in load(out, m)} for m in pair)
    keys = sorted(k for k in set(a) & set(b) if not long_only or (a[k].get("parts") or 1) > 1)
    result = assess.agreement({k: assess.from_answer(a[k]["answer"]) for k in keys},
                              {k: assess.from_answer(b[k]["answer"]) for k in keys}, keys)
    below = [f for f, bar in assess.CONSISTENCY_BASELINE.items() if result["n"] and (result[f] or 0) < bar]
    return {"rubric": f"{assess.PROMPT_VERSION}{' (sessions read in parts)' if long_only else ''}",
            "pair": list(pair), "long_only": long_only, **result, "baseline": assess.CONSISTENCY_BASELINE,
            "below_baseline": below, "ok": bool(result["n"]) and not below}


def build_table(out: Path = DEFAULT_OUT, model: str = assess.DEFAULT_MODEL) -> Path | None:
    """Gather the answers into `reviews.parquet`, replacing it in one step."""
    import duckdb

    records = load(out, model)
    if not records:
        return None
    target = out.expanduser() / "reviews.parquet"
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        ndjson = Path(tmp) / "rows.jsonl"
        ndjson.write_text("\n".join(json.dumps(flat(r), default=str) for r in records) + "\n", encoding="utf-8")
        staged = Path(tmp) / "reviews.parquet"
        con = duckdb.connect()
        con.execute(f"COPY (SELECT * FROM read_json_auto('{ndjson}', sample_size=-1)) TO '{staged}' (FORMAT parquet)")
        con.close()
        staged.replace(target)
    return target


#: Reviewed sessions per week; the shares over the 4 weeks up to each week,
#: because a week holds only a handful of sessions per agent and mode.
REVIEW_SQL = """
WITH weekly AS (
  SELECT date_trunc('week', first_ts::TIMESTAMPTZ)::DATE AS wk, agent, mode,
         count(*) AS n,
         sum((outcome = 'completed')::INT) AS completed,
         sum((outcome IN ('abandoned', 'failed'))::INT) AS not_done,
         sum(smooth::INT) AS smooth
  FROM read_parquet('{path}')
  WHERE first_ts IS NOT NULL
    AND first_ts::TIMESTAMPTZ >= date_trunc('week', now()) - INTERVAL {span} WEEK
  GROUP BY ALL
), rolled AS (
  SELECT wk, agent, mode, n AS reviewed,
         round(sum(completed) OVER w / sum(n) OVER w, 2) AS completed_rate,
         round(sum(not_done) OVER w / sum(n) OVER w, 2) AS not_done_rate,
         round(sum(smooth) OVER w / sum(n) OVER w, 2) AS smooth_rate
  FROM weekly
  WINDOW w AS (PARTITION BY agent, mode ORDER BY wk RANGE BETWEEN INTERVAL 21 DAYS PRECEDING AND CURRENT ROW)
)
SELECT strftime(wk, '%Y-%m-%d') AS week, agent, mode, reviewed, completed_rate, not_done_rate, smooth_rate
FROM rolled
WHERE wk >= date_trunc('week', now()) - INTERVAL {weeks} WEEK
ORDER BY week, agent, mode
"""


def review_kpis(out: Path = DEFAULT_OUT, weeks: int = 4) -> tuple[list[str], list[tuple]]:
    import duckdb

    path = out.expanduser() / "reviews.parquet"
    if not path.is_file():
        raise FileNotFoundError(f"no reviews at {path}: run `aif-insights review` first")
    cur = duckdb.connect().execute(REVIEW_SQL.format(path=path.as_posix(), weeks=int(weeks) - 1,
                                                     span=int(weeks) + 2))
    return [d[0] for d in cur.description], cur.fetchall()


def top_counts(records: list[dict], weeks: int = 4, now: datetime | None = None) -> dict[str, list]:
    """In recent weeks: the most common struggles, root causes and (struggle,
    root cause) pairs, counting every struggle a session had, and the latest
    fix hints (free text, so listed rather than counted)."""
    now = now or datetime.now(UTC)
    since = now.timestamp() - weeks * 7 * 86400
    struggles, causes, pairs, hints = Counter(), Counter(), Counter(), []
    for r in records:
        ts = _ts(r.get("first_ts"))
        if ts is None or ts < since:
            continue
        for s in r["answer"].get("struggles") or []:
            struggles[s["category"]] += 1
            causes[s["root_cause"]] += 1
            pairs[f"{s['category']} ← {s['root_cause']}"] += 1
            hints.append((ts, f"{s['category']}: {s['fix_hint']}"))
    return {"struggles": struggles.most_common(8), "root_causes": causes.most_common(8),
            "pairs": pairs.most_common(8), "fix_hints": [h for _, h in sorted(hints, reverse=True)[:8]]}


def _ts(value) -> float | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).timestamp()


# --- the session page ---------------------------------------------------------------

_CITE = re.compile(r"\[(\d+)\]")


def _cited(text: str, key: str) -> str:
    """Escape `text` and link each [n] to line n of the session's digest."""
    return _CITE.sub(lambda m: f'<a href="#{key}-L{m.group(1)}">[{m.group(1)}]</a>', html.escape(text or ""))


def _lines_links(numbers, key: str) -> str:
    return " ".join(f'<a href="#{key}-L{n}">[{n}]</a>' for n in numbers or [])


def _digest_html(text: str, key: str) -> str:
    out = []
    for line in text.splitlines():
        m = re.match(r"^\[(\d+)\] ", line)
        attr = f' id="{key}-L{m.group(1)}"' if m else ""
        out.append(f"<span{attr}>{html.escape(line)}</span>")
    return "\n".join(out)


def page(out: Path = DEFAULT_OUT, model: str = assess.DEFAULT_MODEL) -> str:
    out = out.expanduser()
    records = sorted(load(out, model), key=lambda r: str(r.get("first_ts") or ""), reverse=True)
    digests = out / "reviews" / "digests"
    cards = []
    for r in records:
        a, key = r["answer"], r["key"]
        struggles = a.get("struggles") or []
        first = struggles[0]["category"] if struggles else "none"
        rows = "".join(
            f"<tr><td>{html.escape(s['category'])}</td><td>{html.escape(s['description'])}<br>"
            f"<small>{html.escape(s.get('why_costly', ''))}</small></td>"
            f"<td>{_lines_links(s.get('evidence_lines') or s.get('turn_range'), key)}</td>"
            f"<td>{html.escape(s['root_cause'])}</td><td>{html.escape(s['fix_hint'])}</td></tr>"
            for s in struggles)
        notes = r.get("part_notes") or []
        parts_html = "" if not notes else (
            f'<details class="d"><summary>Read in {len(notes)} parts: the notes on each</summary><ol>'
            + "".join(f"<li><b>{html.escape(n.get('lines', ''))}</b>: {_cited(n.get('summary', ''), key)}"
                      + "".join(f"<br><small>{html.escape(s['category'])}: {_cited(s['description'], key)} "
                                f"{_lines_links(s.get('evidence_lines'), key)}</small>"
                                for s in n.get("struggles") or []) + "</li>" for n in notes)
            + "</ol></details>")
        digest_file = digests / f"{key}.txt"
        digest_text = digest_file.read_text(encoding="utf-8") if digest_file.is_file() else ""
        when = str(r.get("first_ts") or "")[:16].replace("T", " ")
        cards.append(f"""
<details class="s" id="{html.escape(r['key'])}" data-outcome="{html.escape(a['outcome']['status'])}" data-struggle="{html.escape(' '.join(sorted({s['category'] for s in struggles})) or 'none')}"
  data-agent="{html.escape(r['agent'])}" data-mode="{html.escape(str(r.get('mode')))}" data-user="{html.escape(str(r.get('user')))}">
<summary><span class="when">{html.escape(when)}</span>
<span class="tag o-{html.escape(a['outcome']['status'])}">{html.escape(a['outcome']['status'])}</span>
<span class="tag">{html.escape(first)}</span>
<span class="what">{html.escape(a['task']['summary'])}</span>
<span class="meta">{html.escape(str(r.get('user')))} · {html.escape(r['agent'])} · {html.escape(str(r.get('mode')))} · {html.escape(str(r.get('project') or '?'))}</span></summary>
<div class="body">
<h4>How it went</h4><p>{_cited(a.get('reasoning', ''), key)}</p>
<h4>Outcome: {html.escape(a['outcome']['status'])}</h4>
<p>{_cited(a['outcome']['evidence'], key)} {_lines_links(a['outcome'].get('evidence_lines'), key)}</p>
{f'<h4>Struggles</h4><table><thead><tr><th>Category</th><th>What, and what it cost</th><th>Lines</th><th>Root cause</th><th>Fix hint</th></tr></thead><tbody>{rows}</tbody></table>' if rows else '<h4>No struggle that cost real time</h4>'}
<p class="meta">Task kind {html.escape(a['task']['kind'])} · corrections justified: {html.escape(a.get('human_corrections_justified', ''))} · confidence {html.escape(a.get('confidence', ''))} · {html.escape(r['model'])}, rubric {html.escape(r['rubric'])}{f" · read in {len(notes)} parts, judged by {html.escape(str(r.get('judge_model') or r['model']))}" if notes else ""}</p>
{parts_html}
<details class="d"><summary>Digest</summary><pre>{_digest_html(digest_text, key)}</pre></details>
</div></details>""")
    counts = Counter(r["answer"]["outcome"]["status"] for r in records)
    options = lambda name, values: "".join(  # noqa: E731
        f'<option value="{html.escape(v)}">{html.escape(v)}</option>' for v in values)
    built = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Session reviews</title>
<style>
:root {{ color-scheme: light; --bg:#fcfcfb; --card:#fff; --ink:#0b0b0b; --ink-2:#52514e; --rule:#e4e3df;
  --accent:#2a78d6; --ok:#0a7a45; --warn:#a35f00; --bad:#c23b3a; }}
@media (prefers-color-scheme: dark) {{ :root:not([data-theme="light"]) {{ color-scheme: dark; --bg:#1a1a19;
  --card:#222221; --ink:#f0efec; --ink-2:#c3c2b7; --rule:#3a3a38; --accent:#3987e5; --ok:#3fb97a; --warn:#e0a640; --bad:#e66767; }} }}
:root[data-theme="dark"] {{ color-scheme: dark; --bg:#1a1a19; --card:#222221; --ink:#f0efec; --ink-2:#c3c2b7;
  --rule:#3a3a38; --accent:#3987e5; --ok:#3fb97a; --warn:#e0a640; --bad:#e66767; }}
* {{ box-sizing: border-box; }}
body {{ margin:0; padding:24px 16px 48px; background:var(--bg); color:var(--ink);
  font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }}
main {{ max-width:1180px; margin:0 auto; }}
h1 {{ font-size:22px; margin:0 0 4px; }} h4 {{ margin:12px 0 4px; font-size:13.5px; }}
.sub, .meta {{ color:var(--ink-2); font-size:12.5px; }}
.filters {{ display:flex; flex-wrap:wrap; gap:8px 16px; margin:12px 0; align-items:center; }}
select {{ font:inherit; padding:4px; border-radius:6px; border:1px solid var(--rule); background:var(--card); color:var(--ink); }}
details.s {{ background:var(--card); border:1px solid var(--rule); border-radius:8px; margin:8px 0; }}
details.s > summary {{ cursor:pointer; padding:8px 12px; display:flex; flex-wrap:wrap; gap:4px 10px; align-items:baseline; }}
.when {{ color:var(--ink-2); font-size:12.5px; font-variant-numeric:tabular-nums; }}
.what {{ flex:1 1 320px; min-width:0; }}
.tag {{ font-size:12px; border:1px solid var(--rule); border-radius:10px; padding:0 8px; }}
.o-completed {{ color:var(--ok); }} .o-partial {{ color:var(--warn); }} .o-abandoned, .o-failed {{ color:var(--bad); }}
.body {{ padding:0 12px 12px; border-top:1px solid var(--rule); }}
table {{ border-collapse:collapse; width:100%; display:block; overflow-x:auto; font-size:13px; }}
th, td {{ text-align:left; vertical-align:top; padding:4px 8px; border-bottom:1px solid var(--rule); }}
pre {{ white-space:pre-wrap; word-break:break-word; font:12px/1.5 ui-monospace,Menlo,monospace; max-height:60vh;
  overflow:auto; background:var(--bg); border:1px solid var(--rule); border-radius:6px; padding:8px; }}
pre span:target {{ background:color-mix(in srgb, var(--accent) 25%, transparent); }}
a {{ color:var(--accent); }}
</style></head>
<body><main>
<h1>Session reviews</h1>
<p class="sub">{len(records)} agent sessions judged by {html.escape(model)} (rubric {html.escape(assess.PROMPT_VERSION)}) from
their digests: {", ".join(f"{v} {k}" for k, v in counts.most_common())}. Built {built}. The model's view of the
transcript, not the person's: open a session for its reasoning, and follow a [line] to the digest to check it.
Private data: keep this page on this machine.</p>
<div class="filters">
<label>Outcome <select id="f-outcome"><option value="">all</option>{options("outcome", calibrate.OUTCOMES)}</select></label>
<label>Struggle <select id="f-struggle"><option value="">all</option>{options("s", ["none", *calibrate.STRUGGLES])}</select></label>
<label>Agent <select id="f-agent"><option value="">all</option>{options("a", sorted({r['agent'] for r in records}))}</select></label>
<label>User <select id="f-user"><option value="">all</option>{options("u", sorted({str(r.get('user')) for r in records}))}</select></label>
<label>Mode <select id="f-mode"><option value="">all</option>{options("m", sorted({str(r.get('mode')) for r in records}))}</select></label>
<span class="sub" id="shown"></span>
</div>
{"".join(cards) or '<p class="sub">No reviews yet: run <code>aif-insights review</code>.</p>'}
</main>
<script>
const F = ["outcome", "struggle", "user", "agent", "mode"];
function apply() {{
  let shown = 0;
  for (const el of document.querySelectorAll("details.s")) {{
    const ok = F.every(f => {{ const v = document.getElementById("f-" + f).value;
      return !v || (f === "struggle" ? el.dataset[f].split(" ").includes(v) : el.dataset[f] === v); }});
    el.hidden = !ok; shown += ok ? 1 : 0;
  }}
  document.getElementById("shown").textContent = shown + " shown";
}}
for (const f of F) document.getElementById("f-" + f).addEventListener("change", apply);
document.addEventListener("click", e => {{
  const a = e.target.closest("a[href^='#']"); if (!a) return;
  const line = document.getElementById(a.getAttribute("href").slice(1)); if (!line) return;
  const d = line.closest("details.d"); if (d) d.open = true;
}});
function openHash() {{
  // A link from the weekly report names one session: open it and show it.
  const el = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
  if (!el) return;
  const s = el.closest("details.s"); if (s) {{ s.hidden = false; s.open = true; }}
  const d = el.closest("details.d"); if (d) d.open = true;
  el.scrollIntoView({{block: "start"}});
}}
window.addEventListener("hashchange", openHash);
apply();
openHash();
</script>
</body></html>
"""


def write_page(out: Path = DEFAULT_OUT, target: Path | None = None, model: str = assess.DEFAULT_MODEL) -> Path:
    target = (target or out / "reviews.html").expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(page(out, model), encoding="utf-8")
    return target
