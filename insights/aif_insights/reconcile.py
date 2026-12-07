"""Phase A1: did every session reach the archive?

    aif-insights reconcile [--days 7]

Claude Code sends its telemetry to Grafana Cloud, and every event carries the
session id. For each complete UTC day, the session ids Grafana saw are compared
with those in the session table (`derived/sessions`, which `extract` builds from
the archive). The share archived is the A1 exit test: 7 consecutive days at
`TARGET` or above.

- A session Grafana saw in the last `ACTIVE_WINDOW` is still in progress: the
  collector waits until a transcript is quiet, so it is left out of that day's
  count rather than reported missing.
- Grafana Cloud keeps logs for about two weeks, so each day's result is kept in
  `derived/reconcile.json`. The last `days` days are measured again on every
  run, so a session uploaded late fills its gap; older days stay as recorded.
- The session review runs `claude -p` without keeping a transcript. Its calls
  carry the telemetry label `aif.purpose=review` and are left out. So are
  calls labelled `aif.purpose=benchmark`: replays run in a folder that
  `exclude_cwd` keeps out of the session table. Calls made
  before the label existed (the first review run, 2026-11-27) show as missing.
- Codex is not reconciled: its telemetry also names internal threads that never
  get a transcript of their own, so its ids cannot be compared one to one.

Only counts and session ids are kept; the result stays on this machine. The
Grafana token is read-only and is read from `AIF_GRAFANA_TOKEN` and
`AIF_GRAFANA_URL`, or from the login Keychain (service `aif-insights-grafana`,
accounts `token` and `url`). It is never written anywhere.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from aif_insights import keychain
from aif_insights.derive import DEFAULT_OUT

GRAFANA_SERVICE = "aif-insights-grafana"
LOGS_UID = "grafanacloud-logs"
TARGET = 0.99
NEED_DAYS = 7
ACTIVE_WINDOW = timedelta(hours=2)
RESULTS = "reconcile.json"
#: Every Claude Code session id Grafana saw in the window ending at the query time.
#: The session review's own calls (`aif.purpose=review`, no transcript) and benchmark
#: replays (`aif.purpose=benchmark`, kept out of the session table) are left out.
SESSIONS_QUERY = ('sum by (session_id) (count_over_time({service_name="claude-code"} '
                  '| session_id != "" | aif_purpose != "review" | aif_purpose != "benchmark" [%ds]))')
#: A free Grafana Cloud stack sleeps when idle and answers 503 while it wakes.
WAKE_TRIES = 6
WAKE_WAIT_S = 30

Post = Callable[[str, dict], dict]


def credentials(env=os.environ, read=keychain.read) -> tuple[str, str] | None:
    """(url, token) from the environment, else the Keychain; None if either is missing."""
    url = env.get("AIF_GRAFANA_URL") or read("url", service=GRAFANA_SERVICE)
    token = env.get("AIF_GRAFANA_TOKEN") or read("token", service=GRAFANA_SERVICE)
    return (url.rstrip("/"), token) if url and token else None


def poster(url: str, token: str, *, tries: int = WAKE_TRIES, wait_s: float = WAKE_WAIT_S,
           sleep: Callable[[float], None] = time.sleep, opener=urllib.request.urlopen) -> Post:
    def post(path: str, body: dict) -> dict:
        req = urllib.request.Request(url + path, data=json.dumps(body).encode("utf-8"), method="POST",
                                     headers={"Authorization": f"Bearer {token}",
                                              "Content-Type": "application/json"})
        for attempt in range(1, tries + 1):
            try:
                with opener(req, timeout=120) as resp:
                    return json.load(resp)
            except urllib.error.HTTPError as exc:
                if exc.code == 503 and attempt < tries:
                    sleep(wait_s)  # the stack is waking up
                    continue
                # The body names the problem (a bad query, a series limit); the token is not in it.
                raise RuntimeError(f"Grafana answered {exc.code}: "
                                   f"{exc.read()[:300].decode('utf-8', 'replace')}") from None
        raise AssertionError("unreachable")
    return post


def seen_sessions(post: Post, start: datetime, end: datetime) -> set[str]:
    """The Claude Code session ids with at least one event in [start, end)."""
    at = int(end.timestamp() * 1000)
    query = {"refId": "A", "datasource": {"uid": LOGS_UID, "type": "loki"}, "queryType": "instant",
             "expr": SESSIONS_QUERY % int((end - start).total_seconds())}
    result = post("/api/ds/query", {"from": str(at - 1000), "to": str(at), "queries": [query]})
    answer = (result.get("results") or {}).get("A") or {}
    if answer.get("error"):
        raise RuntimeError(f"Grafana query failed: {answer['error'][:300]}")
    ids = set()
    for frame in answer.get("frames") or []:
        for f in frame.get("schema", {}).get("fields", []):
            sid = (f.get("labels") or {}).get("session_id")
            if sid:
                ids.add(sid)
    return ids


def archived_sessions(out: Path) -> set[str]:
    """Every Claude Code session id in the session table, whatever its day."""
    import duckdb

    table = (out / "sessions").as_posix()
    if not Path(table).is_dir():
        raise FileNotFoundError(f"no session table at {table}: run `aif-insights extract` first")
    rows = duckdb.connect().execute(
        f"SELECT DISTINCT session_id::VARCHAR FROM read_parquet('{table}/*/*.parquet', hive_partitioning = true) "
        "WHERE agent = 'claude-code'").fetchall()
    return {r[0] for r in rows}


def day_row(day: date, seen: set[str], archived: set[str], active: set[str]) -> dict:
    in_progress = (seen & active) - archived
    counted = seen - in_progress
    missing = sorted(counted - archived)
    found = len(counted) - len(missing)
    return {"day": day.isoformat(), "seen": len(seen), "in_progress": len(in_progress),
            "archived": found, "missing": missing,
            "share": round(found / len(counted), 4) if counted else None}


def load(out: Path) -> dict[str, dict]:
    path = out / RESULTS
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def run(out: Path = DEFAULT_OUT, days: int = NEED_DAYS, *, post: Post | None = None,
        now: datetime | None = None) -> list[dict]:
    """Measure the last `days` complete UTC days, store them with the earlier
    results, and return every stored day, oldest first."""
    out = out.expanduser()
    now = now or datetime.now(UTC)
    if post is None:
        creds = credentials()
        if creds is None:
            raise RuntimeError("no Grafana credentials: set AIF_GRAFANA_URL and AIF_GRAFANA_TOKEN, or store "
                               f"them in the Keychain (service {GRAFANA_SERVICE}, accounts url and token)")
        post = poster(*creds)
    archived = archived_sessions(out)
    active = seen_sessions(post, now - ACTIVE_WINDOW, now)
    today = datetime(now.year, now.month, now.day, tzinfo=UTC)
    results = load(out)
    for back in range(days, 0, -1):
        start = today - timedelta(days=back)
        row = day_row(start.date(), seen_sessions(post, start, start + timedelta(days=1)), archived, active)
        results[row["day"]] = row
    path = out / RESULTS
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(results, indent=1, sort_keys=True), encoding="utf-8")
    tmp.replace(path)
    return [results[d] for d in sorted(results)]


def exit_test(rows: list[dict], need: int = NEED_DAYS, target: float = TARGET) -> tuple[bool, str]:
    """Pass when the latest `need` days are consecutive and each archived at
    least `target` of its sessions. A day with no sessions has nothing to miss
    and passes."""
    streak = 0
    previous: date | None = None
    for row in reversed(rows):
        day = date.fromisoformat(row["day"])
        if previous is not None and day != previous - timedelta(days=1):
            break  # a day not measured breaks the run
        if row["share"] is not None and row["share"] < target:
            break
        streak, previous = streak + 1, day
    ok = streak >= need
    return ok, (f"A1 exit test {'passed' if ok else 'not yet passed'}: {streak} consecutive day(s) "
                f"at {target:.0%} or above, {need} needed")


def table(rows: list[dict]) -> str:
    if not rows:
        return "no days measured"
    head = ["day (UTC)", "seen", "in progress", "archived", "missing", "share"]
    cells = [head] + [[r["day"], str(r["seen"]), str(r["in_progress"]), str(r["archived"]),
                       str(len(r["missing"])), "-" if r["share"] is None else f"{r['share']:.1%}"]
                      for r in rows]
    widths = [max(len(row[i]) for row in cells) for i in range(len(head))]
    return "\n".join("  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)).rstrip() for row in cells)
