"""Phase A2: the core KPIs in Grafana Cloud.

    aif-insights grafana [--dry-run]       send today's values (or print them)
    aif-insights grafana --dashboard PATH  write the dashboard to import in Grafana

Each run measures the KPIs over the last `WINDOW_DAYS` complete UTC days and
sends them as OpenTelemetry gauges, the way Claude Code sends its own
telemetry: one metric `aif_kpi` and its sample size `aif_kpi_samples`, with the
labels `kpi`, `agent`, `mode`, `repo` and `env` ("all" where a value is not split
that way). The formulas are the KPI queries' own (`changes.SESSION_KPIS`,
`changes.PR_KPIS`), so Grafana and the local dashboard agree.

Team totals only: no person, no session id, no transcript text leaves the
machine. Grafana's metric store takes only recent samples, so its panels show
history from the first push; the local dashboard keeps the full history.

The OTLP endpoint and its header are read from `AIF_OTLP_ENDPOINT` and
`AIF_OTLP_HEADERS`, or from the login Keychain (service `aif-insights-otlp`,
accounts `endpoint` and `headers`): the same write-only token Claude Code's
telemetry uses. It is never written anywhere.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from aif_insights import changes, keychain, reconcile, weekly
from aif_insights.derive import DEFAULT_OUT, PR_SQL

OTLP_SERVICE = "aif-insights-otlp"
WINDOW_DAYS = 7
METRIC = "aif_kpi"
SAMPLES = "aif_kpi_samples"
PROM_UID = "grafanacloud-prom"
LABELS = ("kpi", "agent", "mode", "repo", "env")
#: Deployments per window and their health, from `aif-insights deploys`.
DEPLOY_KPIS = ("deploys", "change_fail_rate", "recovery_h")


@dataclass(frozen=True)
class Point:
    kpi: str
    value: float
    samples: int
    agent: str = "all"
    mode: str = "all"
    repo: str = "all"
    env: str = "all"

    def labels(self) -> dict[str, str]:
        return {k: getattr(self, k) for k in LABELS}


def _window(today: date) -> tuple[date, date]:
    return today - timedelta(days=WINDOW_DAYS), today


def _rows(sql: str) -> list[dict]:
    import duckdb

    cur = duckdb.connect().execute(sql)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r, strict=True)) for r in cur.fetchall()]


def _between(col: str, since: date, until: date) -> str:
    return (f"{col}::TIMESTAMPTZ >= '{since.isoformat()}'::TIMESTAMPTZ "
            f"AND {col}::TIMESTAMPTZ < '{until.isoformat()}'::TIMESTAMPTZ")


def session_points(out: Path, since: date, until: date) -> list[Point]:
    """Session KPIs for everyone, per agent, and per agent and mode."""
    weeks = round((until - since).days / 7, 3)
    values = ", ".join(f"{v.format(weeks=weeks)} AS \"{k}\", {n} AS \"{k}__n\""
                       for k, (v, n) in changes.SESSION_KPIS.items())
    table = f"read_parquet('{(out / 'sessions').as_posix()}/*/*.parquet', hive_partitioning = true)"
    rows = _rows(f"SELECT agent, mode, {values} FROM {table} "
                 f"WHERE kind = 'agent' AND first_ts IS NOT NULL AND {_between('first_ts', since, until)} "
                 "GROUP BY GROUPING SETS ((), (agent), (agent, mode))")
    return [Point(k, float(r[k]), int(r[f"{k}__n"]), agent=r["agent"] or "all", mode=r["mode"] or "all")
            for r in rows for k in changes.SESSION_KPIS if r[k] is not None]


def pr_points(out: Path, since: date, until: date) -> list[Point]:
    """PR KPIs for everyone, per agent, per repository, and both. A PR worked on
    by both agents counts under "claude-code+codex"."""
    if not ((out / "prs.parquet").is_file() and (out / "links.parquet").is_file()):
        return []
    values = ", ".join(f"{v} AS \"{k}\", {n} AS \"{k}__n\"" for k, (v, n) in changes.PR_KPIS.items())
    rows = _rows(PR_SQL.format(path=out.as_posix())
                 + f"SELECT agent, repo, {values} FROM per_pr WHERE {_between('created_at', since, until)} "
                   "GROUP BY GROUPING SETS ((), (agent), (repo), (agent, repo))")
    return [Point(k, float(r[k]), int(r[f"{k}__n"]), agent=r["agent"] or "all", repo=r["repo"] or "all")
            for r in rows for k in changes.PR_KPIS if r[k] is not None]


def review_points(out: Path, since: date, until: date, records: list[dict] | None = None) -> list[Point]:
    """Review KPIs for everyone: the reviews of the sessions in the window."""
    from aif_insights import review

    records = review.load(out) if records is None else records
    if not records:
        return []
    points = []
    for kpi in changes.REVIEW_KPIS:
        change = changes.Change(id=kpi, title=kpi, repo="*", kpi=kpi, shipped=until)
        value, n = changes._review_value(out, change, since, until, records)
        if value is not None:
            points.append(Point(kpi, float(value), n))
    return points


def deploy_points(out: Path, since: date, until: date) -> list[Point]:
    """Per environment: finished deployments, the share that failed the change,
    and the median recovery time. Recorded deployments only, not estimates."""
    if not (out / "deploys.parquet").is_file():
        return []
    rows = _rows(f"""SELECT env, count(*) FILTER (WHERE status = 'done') AS deploys,
                            round(avg(failed_change::INT), 3) AS change_fail_rate,
                            round(median(recovery_h), 2) AS recovery_h, count(*) AS n,
                            count(recovery_h) AS recoveries
                     FROM read_parquet('{(out / 'deploys.parquet').as_posix()}')
                     WHERE source = 'dokploy' AND {_between('"at"', since, until)} GROUP BY env""")
    points = []
    for r in rows:
        points.append(Point("deploys", float(r["deploys"]), int(r["n"]), env=r["env"]))
        if r["change_fail_rate"] is not None:
            points.append(Point("change_fail_rate", float(r["change_fail_rate"]), int(r["n"]), env=r["env"]))
        if r["recovery_h"] is not None:
            points.append(Point("recovery_h", float(r["recovery_h"]), int(r["recoveries"]), env=r["env"]))
    return points


def archive_points(out: Path) -> list[Point]:
    """The share archived on the latest day the reconciliation measured."""
    rows = [r for d, r in sorted(reconcile.load(out).items()) if r.get("share") is not None]
    if not rows:
        return []
    last = rows[-1]
    return [Point("archived_share", float(last["share"]), int(last["seen"] - last["in_progress"]),
                  agent="claude-code")]


def snapshot(out: Path = DEFAULT_OUT, today: date | None = None, *, records: list[dict] | None = None) -> list[Point]:
    out = out.expanduser()
    today = today or datetime.now(UTC).date()
    since, until = _window(today)
    if not (out / "sessions").is_dir():
        raise FileNotFoundError(f"no session table at {out / 'sessions'}: run `aif-insights extract` first")
    return (session_points(out, since, until) + pr_points(out, since, until)
            + review_points(out, since, until, records) + deploy_points(out, since, until) + archive_points(out))


# --- sending -----------------------------------------------------------------

def credentials(env=os.environ, read=keychain.read) -> tuple[str, dict[str, str]] | None:
    """(metrics URL, headers), or None when either part is missing. The header
    is in OTEL_EXPORTER_OTLP_HEADERS form: `Name=value,...`, values URL-encoded."""
    endpoint = env.get("AIF_OTLP_ENDPOINT") or read("endpoint", service=OTLP_SERVICE)
    raw = env.get("AIF_OTLP_HEADERS") or read("headers", service=OTLP_SERVICE)
    if not endpoint or not raw:
        return None
    headers = {}
    for part in raw.split(","):
        name, _, value = part.partition("=")
        if name.strip() and value:
            headers[name.strip()] = urllib.parse.unquote(value.strip())
    return endpoint.rstrip("/") + "/v1/metrics", headers


def payload(points: list[Point], at: float | None = None) -> dict:
    """An OTLP/JSON metrics request: one gauge for the values, one for the sample sizes."""
    stamp = str(int((time.time() if at is None else at) * 1e9))

    # No unit: Grafana's OTLP-to-Prometheus naming would add `_ratio` for "1".
    def gauge(name: str, value) -> dict:
        return {"name": name, "gauge": {"dataPoints": [
            {"attributes": [{"key": k, "value": {"stringValue": v}} for k, v in p.labels().items()],
             "timeUnixNano": stamp, "asDouble": float(value(p))} for p in points]}}

    return {"resourceMetrics": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "aif-insights"}}]},
        "scopeMetrics": [{"scope": {"name": "aif_insights.grafana"}, "metrics": [
            gauge(METRIC, lambda p: p.value), gauge(SAMPLES, lambda p: p.samples)]}]}]}


def send(points: list[Point], url: str, headers: dict[str, str], *, opener=urllib.request.urlopen) -> None:
    body = json.dumps(payload(points)).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={**headers, "Content-Type": "application/json"})
    try:
        with opener(req, timeout=60) as resp:
            text = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Grafana answered {exc.code}: {exc.read()[:300].decode('utf-8', 'replace')}") from None
    # OTLP answers 200 with a partial-success note when it dropped points.
    try:
        partial = (json.loads(text) if text.strip() else {}).get("partialSuccess") or {}
    except json.JSONDecodeError:
        partial = {}
    if int(partial.get("rejectedDataPoints") or 0):
        raise RuntimeError(f"Grafana dropped {partial['rejectedDataPoints']} points: "
                           f"{str(partial.get('errorMessage', ''))[:300]}")


def push(out: Path = DEFAULT_OUT, *, today: date | None = None, creds=None, sender=send) -> dict:
    creds = creds or credentials()
    if creds is None:
        raise RuntimeError("no OTLP credentials: set AIF_OTLP_ENDPOINT and AIF_OTLP_HEADERS, or store them in "
                           f"the Keychain (service {OTLP_SERVICE}, accounts endpoint and headers)")
    points = snapshot(out, today)
    sender(points, *creds)
    return {"points": len(points), "kpis": len({p.kpi for p in points})}


# --- the dashboard -----------------------------------------------------------

#: (kpi, title, unit, which labels the panel follows)
PANELS = [
    ("cost_per_merged_pr", "Cost per merged PR", "currencyUSD", "pr"),
    ("first_pass_ci", "First-pass CI rate", "percentunit", "pr"),
    ("rework_rate", "Rework rate", "percentunit", "pr"),
    ("lead_time_h", "Lead time (median hours)", "h", "pr"),
    ("attention_min_per_merged_pr", "Attention per merged PR (minutes)", "m", "pr"),
    ("correction_loops", "Correction loops per session", "none", "session"),
    ("autonomy_span_min", "Autonomy span (median minutes)", "m", "session"),
    ("abandoned_rate", "Abandoned-session rate", "percentunit", "session"),
    ("tool_error_rate", "Tool error rate", "percentunit", "session"),
    ("test_loop_rate", "Sessions with a test loop", "percentunit", "session"),
    ("wait_per_active_hour", "Waiting for a person, per active hour", "none", "session"),
    ("cost_usd", "Agent cost per week", "currencyUSD", "session"),
    ("completed_rate", "Reviewed sessions completed", "percentunit", "all"),
    ("smooth_rate", "Reviewed sessions without a struggle", "percentunit", "all"),
    ("struggle_minutes", "Struggle minutes per reviewed session", "m", "all"),
    ("deploys", "Deployments (last 7 days)", "none", "deploy"),
    ("change_fail_rate", "Change-fail rate", "percentunit", "deploy"),
    ("recovery_h", "Recovery time (median hours)", "h", "deploy"),
    ("archived_share", "Sessions archived (A1 exit test: 99%)", "percentunit", "all"),
]


def _selector(kpi: str, follows: str) -> str:
    labels = {"kpi": kpi, "agent": "$agent", "mode": "all", "repo": "$repo", "env": "all"}
    if follows == "session":
        labels.update(repo="all", mode="$mode")
    elif follows in ("all", "deploy"):
        labels.update(agent="all" if kpi != "archived_share" else "claude-code", repo="all")
        if follows == "deploy":
            labels["env"] = "$env"
    return ", ".join(f'{k}="{v}"' for k, v in labels.items())


def dashboard() -> dict:
    """A Grafana dashboard reading `aif_kpi` from the Grafana Cloud metrics store."""
    ds = {"type": "prometheus", "uid": PROM_UID}

    def variable(name: str, label: str, default: str = "all") -> dict:
        return {"name": name, "label": label, "type": "query", "datasource": ds,
                "query": {"query": f"label_values({METRIC}, {name})", "refId": name},
                "current": {"text": default, "value": default}, "refresh": 2, "sort": 1}

    panels = []
    for i, (kpi, title, unit, follows) in enumerate(PANELS):
        sel = _selector(kpi, follows)
        panels.append({
            "id": i + 1, "type": "timeseries", "title": title, "datasource": ds,
            "description": f"`{kpi}` over the {WINDOW_DAYS} days before each daily run. "
                           "Hover for the sample size it rests on.",
            "gridPos": {"x": (i % 3) * 8, "y": (i // 3) * 8, "w": 8, "h": 8},
            "fieldConfig": {"defaults": {"unit": unit, "custom": {"spanNulls": True, "pointSize": 6,
                                                                   "showPoints": "always"}}, "overrides": [
                {"matcher": {"id": "byName", "options": "samples"},
                 "properties": [{"id": "custom.hideFrom", "value": {"viz": True, "legend": True,
                                                                     "tooltip": False}}, {"id": "unit", "value": "none"}]}]},
            "options": {"legend": {"showLegend": False}, "tooltip": {"mode": "multi"}},
            "targets": [{"refId": "A", "datasource": ds, "expr": f"max({METRIC}{{{sel}}})", "legendFormat": "value"},
                        {"refId": "B", "datasource": ds, "expr": f"max({SAMPLES}{{{sel}}})", "legendFormat": "samples"}],
        })
    return {"title": "AI Factory KPIs", "uid": "aif-kpis", "tags": ["aif-insights"], "timezone": "utc",
            "time": {"from": "now-90d", "to": "now"}, "schemaVersion": 39, "editable": True,
            "description": "Team totals from aif-insights, sent daily. Not a personal leaderboard.",
            # Deployments are always per environment, so that picker starts on prod.
            "templating": {"list": [variable("agent", "Agent"), variable("mode", "Mode"),
                                    variable("repo", "Repository"), variable("env", "Environment", "prod")]},
            "panels": panels}


def write_dashboard(path: Path) -> Path:
    path = path.expanduser()
    path.write_text(json.dumps(dashboard(), indent=1) + "\n", encoding="utf-8")
    return path


def lines(points: list[Point]) -> list[str]:
    """`--dry-run` output: one line per point, overall values first."""
    order = {k: i for i, (k, *_rest) in enumerate(PANELS)}
    rank = sorted(points, key=lambda p: (order.get(p.kpi, 99), p.agent != "all", p.repo != "all",
                                          p.mode != "all", p.agent, p.repo, p.mode, p.env))
    return [f"{p.kpi:30} {weekly._val(p.value):>9} (n={p.samples:<4}) "
            + " ".join(f"{k}={v}" for k, v in p.labels().items() if k != "kpi" and v != "all") for p in rank]
