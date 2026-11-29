"""Phase A2b: one local HTML page with the weekly KPI trends.

    aif-insights dashboard [--out DIR] [--weeks N] [--html PATH]

The page is built from the derived tables and is self-contained (no scripts
or fonts from the network). It holds private data, so it stays on this
machine: it is written under the derived folder, never into the repository.
"""
from __future__ import annotations

import html
from datetime import UTC, datetime
from pathlib import Path

from aif_insights.derive import DEFAULT_OUT, batch_calls, kpis, pr_kpis

#: (column, title, unit note). Order is the page order.
SESSION_KPIS = [
    ("sessions", "Sessions", "count"),
    ("correction_loops", "Correction loops per session", "corrections + interrupts"),
    ("autonomy_span_min", "Autonomy span", "median minutes between human interventions"),
    ("abandoned_rate", "Abandoned-session rate", "share with no commit, push or PR"),
    ("tool_error_rate", "Tool error rate", "failed tool calls / tool calls"),
    ("test_loop_rate", "Test-loop rate", "share of sessions failing one test 3+ times"),
    ("wait_per_active_hour", "Wait for a person", "hours waiting 10 min-8 h per hour the agent worked"),
    ("cost_usd", "Cost", "USD, Claude only, token-equivalent"),
]
BATCH_KPIS = [
    ("calls", "Batch calls", "count"),
    ("cost_usd", "Batch cost", "USD, Claude only, token-equivalent"),
]
PR_KPIS = [
    ("merged", "Merged PRs", "count, by week opened"),
    ("cost_per_merged_pr", "Cost per merged PR", "USD, Claude only, token-equivalent"),
    ("first_pass_ci", "First-pass CI rate", "share green on first CI run, docs-only excluded"),
    ("rework_rate", "Rework rate", "share with commits after the first review"),
    ("attention_min_per_merged_pr", "Human attention per merged PR", "estimated minutes"),
    ("lead_time_h", "Lead time", "median hours, opened to merged"),
]
DEPLOY_KPIS = [
    ("deploys", "Successful deployments", "count; before recording began, estimated from merges"),
    ("merge_to_deploy_h", "Merge to deploy", "median hours, PR merged to live"),
    ("change_fail_rate", "Change failure rate", "share of recorded deployments that failed or were reverted"),
    ("recovery_h", "Recovery time", "median hours, failed deployment to the next good one"),
]
REVIEW_KPIS = [
    ("reviewed", "Sessions reviewed", "count"),
    ("completed_rate", "Completed", "share the model judged completed, over the 4 weeks to each point"),
    ("not_done_rate", "Abandoned or failed", "share judged abandoned or failed, over the 4 weeks to each point"),
    ("smooth_rate", "Went smoothly", "share with no struggle that cost real time, over the 4 weeks to each point"),
]
#: Reference categorical palette, fixed order (light, dark).
SERIES = [("#2a78d6", "#3987e5"), ("#eb6834", "#d95926"), ("#1baf7a", "#199e70"),
          ("#eda100", "#c98500"), ("#e87ba4", "#d55181"), ("#008300", "#0ca30c"),
          ("#6250d6", "#9085e9"), ("#e34948", "#e66767")]
W, H, PAD_L, PAD_R, PAD_T, PAD_B = 520, 230, 48, 150, 14, 34
LABEL_GAP = 14


def _series(columns: list[str], rows: list[tuple]) -> tuple[list[str], dict[str, dict[str, dict]]]:
    weeks = sorted({r[0] for r in rows})
    out: dict[str, dict[str, dict]] = {}
    for r in rows:
        rec = dict(zip(columns, r, strict=True))
        out.setdefault(f"{rec['agent']} · {rec['mode']}", {})[rec["week"]] = rec
    return weeks, dict(sorted(out.items()))


def _tick(v: float, top: float) -> str:
    return f"{v:,.0f}" if top >= 10 else f"{v:.2f}".rstrip("0").rstrip(".")


def _fmt(v) -> str:
    if v is None:
        return "–"
    if isinstance(v, float):
        return f"{v:,.3f}".rstrip("0").rstrip(".") if abs(v) < 10 else f"{v:,.1f}"
    return f"{v:,}"


def _chart(key: str, title: str, note: str, weeks: list[str],
           series: dict[str, dict[str, dict]], colors: dict[str, int]) -> str:
    values = [s[w][key] for s in series.values() for w in s if s[w].get(key) is not None]
    if not values:
        return (f'<section class="card"><h3>{html.escape(title)}</h3>'
                f'<p class="note">{html.escape(note)}</p><p class="empty">No data yet.</p></section>')
    top = max(values) or 1
    x0, x1, y0, y1 = PAD_L, W - PAD_R, H - PAD_B, PAD_T

    def x(i: int) -> float:
        return x0 + (x1 - x0) * (i / max(len(weeks) - 1, 1))

    def y(v: float) -> float:
        return y0 - (y0 - y1) * (v / top)

    parts = [f'<line class="axis" x1="{x0}" y1="{y0}" x2="{x1}" y2="{y0}"/>']
    for frac in (0.5, 1.0):
        parts.append(f'<line class="grid" x1="{x0}" y1="{y(top * frac):.1f}" x2="{x1}" '
                     f'y2="{y(top * frac):.1f}"/><text class="tick" x="{x0 - 6}" '
                     f'y="{y(top * frac) + 4:.1f}" text-anchor="end">{_tick(top * frac, top)}</text>')
    parts.append(f'<text class="tick" x="{x0 - 6}" y="{y0 + 4}" text-anchor="end">0</text>')
    for i in sorted({0, len(weeks) - 1, len(weeks) // 2}):
        anchor = "start" if i == 0 else "end" if i == len(weeks) - 1 else "middle"
        parts.append(f'<text class="tick" x="{x(i):.1f}" y="{H - 6}" text-anchor="{anchor}">'
                     f'{weeks[i][5:]}</text>')
    labels = []
    for name, points in series.items():
        slot = colors[name]
        pts = [(i, points[w][key]) for i, w in enumerate(weeks)
               if w in points and points[w].get(key) is not None]
        if not pts:
            continue
        path = " ".join(f"{'M' if j == 0 else 'L'}{x(i):.1f},{y(v):.1f}" for j, (i, v) in enumerate(pts))
        parts.append(f'<path class="line s{slot}" d="{path}"/>')
        for i, v in pts:
            tip = html.escape(f"{name}, week of {weeks[i]}: {_fmt(v)}")
            parts.append(f'<g class="pt"><circle class="dot s{slot}" cx="{x(i):.1f}" cy="{y(v):.1f}" '
                         f'r="4"/><circle class="hit" cx="{x(i):.1f}" cy="{y(v):.1f}" r="12">'
                         f'<title>{tip}</title></circle></g>')
        labels.append((y(pts[-1][1]), name))
    # End labels, nudged apart so they never overlap.
    # End labels: spaced at least LABEL_GAP apart, then lifted together if the
    # lowest would drop below the plot, so they never overlap or hit the axis.
    labels.sort()
    placed: list[float] = []
    for want, _name in labels:
        placed.append(max(want, placed[-1] + LABEL_GAP) if placed else want)
    lift = max(0.0, (placed[-1] if placed else 0) - y0)
    for (_want, name), ly in zip(labels, (p - lift for p in placed), strict=True):
        parts.append(f'<text class="end" x="{x1 + 8}" y="{ly + 4:.1f}">{html.escape(name.split(" · ")[0])}'
                     f' <tspan class="muted">{html.escape(name.split(" · ")[1])}</tspan></text>')
    table = "".join(
        f"<tr><td>{w}</td>" + "".join(f"<td>{_fmt(series[n].get(w, {}).get(key))}</td>" for n in series)
        + "</tr>" for w in weeks)
    head = "".join(f"<th>{html.escape(n)}</th>" for n in series)
    return (f'<section class="card"><h3>{html.escape(title)}</h3><p class="note">{html.escape(note)}</p>'
            f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="{html.escape(title)} by week">'
            f'{"".join(parts)}</svg><details><summary>Table</summary><table><thead><tr><th>Week</th>'
            f'{head}</tr></thead><tbody>{table}</tbody></table></details></section>')


def _tops(tops: dict[str, list]) -> str:
    def block(title: str, note: str, items: list[tuple[str, int]]) -> str:
        if not items:
            return ""
        rows = "".join(f"<tr><td>{html.escape(str(k))}</td><td>{v}</td></tr>" for k, v in items)
        return (f'<section class="card"><h3>{html.escape(title)}</h3><p class="note">{html.escape(note)}</p>'
                f'<table class="list"><tbody>{rows}</tbody></table></section>')
    hints = "".join(f"<li>{html.escape(h)}</li>" for h in tops["fix_hints"])
    return (block("Most common struggles", "struggles that cost real time", tops["struggles"])
            + block("Root causes", "what the factory could change", tops["root_causes"])
            + block("Struggle ← root cause", "the most common pairs", tops["pairs"])
            + (f'<section class="card"><h3>Latest fix hints</h3><p class="note">the model\'s cheapest '
               f'prevention, newest first; see <a href="reviews.html">the session reviews</a> for the rest</p>'
               f'<ul class="hints">{hints}</ul></section>' if hints else ""))


def _legend(colors: dict[str, int]) -> str:
    return '<ul class="legend">' + "".join(
        f'<li><span class="swatch s{slot}"></span>{html.escape(name)}</li>'
        for name, slot in colors.items()) + "</ul>"


def render(out: Path = DEFAULT_OUT, weeks: int = 12) -> str:
    columns, rows = kpis(out, weeks)
    s_weeks, s_series = _series(columns, rows)
    try:
        pcolumns, prows = pr_kpis(out, weeks)
    except FileNotFoundError:
        pcolumns, prows = [], []
    p_weeks, p_series = _series(pcolumns, prows) if prows else ([], {})
    bcolumns, brows = batch_calls(out, weeks)
    b_weeks, b_series = _series(bcolumns, brows) if brows else ([], {})
    from aif_insights.deploys import deploy_kpis
    try:
        dcolumns, drows = deploy_kpis(out, weeks)
    except FileNotFoundError:
        dcolumns, drows = [], []
    d_weeks, d_series = _series(dcolumns, drows) if drows else ([], {})
    from aif_insights import review
    try:
        rcolumns, rrows = review.review_kpis(out, weeks)
    except FileNotFoundError:
        rcolumns, rrows = [], []
    r_weeks, r_series = _series(rcolumns, rrows) if rrows else ([], {})
    tops = review.top_counts(review.load(out), weeks)
    from aif_insights.weekly import latest
    report = latest(out)
    weekly_link = (f' The latest weekly report: <a href="weekly/{html.escape(report.name)}">{html.escape(report.stem)}</a>.'
                   if report else "")
    names = sorted(set(s_series) | set(p_series) | set(b_series) | set(d_series) | set(r_series))
    colors = {n: i % len(SERIES) + 1 for i, n in enumerate(names)}  # entity -> fixed slot
    slots = "\n".join(f"  --s{i}: {light};" for i, (light, _) in enumerate(SERIES, 1))
    dark = "\n".join(f"  --s{i}: {d};" for i, (_, d) in enumerate(SERIES, 1))
    rules = "\n".join(f".s{i}{{stroke:var(--s{i});fill:var(--s{i})}} .line.s{i}{{fill:none}} "
                      f".swatch.s{i}{{background:var(--s{i})}}" for i in range(1, len(SERIES) + 1))
    s_cards = "".join(_chart(k, t, n, s_weeks, s_series, colors) for k, t, n in SESSION_KPIS) \
        if s_weeks else '<p class="empty">No sessions in this period.</p>'
    p_cards = "".join(_chart(k, t, n, p_weeks, p_series, colors) for k, t, n in PR_KPIS) \
        if p_weeks else '<p class="empty">No linked PRs yet: run <code>aif-insights github</code>.</p>'
    b_cards = "".join(_chart(k, t, n, b_weeks, b_series, colors) for k, t, n in BATCH_KPIS) \
        if b_weeks else '<p class="empty">No batch calls in this period.</p>'
    d_cards = "".join(_chart(k, t, n, d_weeks, d_series, colors) for k, t, n in DEPLOY_KPIS) \
        if d_weeks else '<p class="empty">No deployments yet: run <code>aif-insights deploys</code>.</p>'
    r_cards = ("".join(_chart(k, t, n, r_weeks, r_series, colors) for k, t, n in REVIEW_KPIS) + _tops(tops)) \
        if r_weeks else '<p class="empty">No reviews yet: run <code>aif-insights review</code>.</p>'
    built = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Factory KPIs</title>
<style>
:root {{
  color-scheme: light;
  --bg: #fcfcfb; --card: #ffffff; --ink: #0b0b0b; --ink-2: #52514e; --rule: #e4e3df;
{slots}
}}
@media (prefers-color-scheme: dark) {{
  :root:not([data-theme="light"]) {{
    color-scheme: dark;
    --bg: #1a1a19; --card: #222221; --ink: #f0efec; --ink-2: #c3c2b7; --rule: #3a3a38;
{dark}
  }}
}}
:root[data-theme="dark"] {{
  color-scheme: dark;
  --bg: #1a1a19; --card: #222221; --ink: #f0efec; --ink-2: #c3c2b7; --rule: #3a3a38;
{dark}
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; padding: 24px 16px 48px; background: var(--bg); color: var(--ink);
  font: 14px/1.45 system-ui, -apple-system, "Segoe UI", sans-serif; }}
main {{ max-width: 1180px; margin: 0 auto; }}
h1 {{ font-size: 22px; margin: 0 0 4px; }} h2 {{ font-size: 16px; margin: 32px 0 4px; }}
h3 {{ font-size: 14px; margin: 0; }}
.note, .sub {{ color: var(--ink-2); margin: 2px 0 8px; font-size: 12.5px; }}
.grid-cards {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 460px), 1fr)); gap: 16px; }}
.card {{ background: var(--card); border: 1px solid var(--rule); border-radius: 10px; padding: 14px 14px 8px; min-width: 0; }}
svg {{ width: 100%; height: auto; display: block; overflow: visible; }}
.axis {{ stroke: var(--ink-2); stroke-width: 1; }} .grid {{ stroke: var(--rule); stroke-width: 1; }}
.tick {{ fill: var(--ink-2); font-size: 11px; }}
.end {{ fill: var(--ink); font-size: 11.5px; }} .muted {{ fill: var(--ink-2); }}
.line {{ stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }}
.dot {{ stroke: var(--card); stroke-width: 2; }}
.hit {{ fill: transparent; stroke: none; cursor: crosshair; }}
.pt:hover .dot {{ r: 6; }}
{rules}
.legend {{ list-style: none; display: flex; flex-wrap: wrap; gap: 6px 18px; padding: 0; margin: 12px 0 0; }}
.legend li {{ display: flex; align-items: center; gap: 6px; font-size: 13px; }}
.swatch {{ width: 14px; height: 3px; border-radius: 2px; display: inline-block; }}
details {{ margin-top: 6px; font-size: 12.5px; }} summary {{ cursor: pointer; color: var(--ink-2); }}
table {{ border-collapse: collapse; width: 100%; margin-top: 6px; overflow-x: auto; display: block; }}
th, td {{ text-align: right; padding: 3px 8px; border-bottom: 1px solid var(--rule); white-space: nowrap; }}
th:first-child, td:first-child {{ text-align: left; }}
.empty {{ color: var(--ink-2); }}
.hints {{ margin: 4px 0 8px; padding-left: 18px; font-size: 13px; }}
table.list td {{ white-space: normal; text-align: left; }} table.list td:last-child {{ text-align: right; }}
a {{ color: var(--s1); }}
code {{ font-size: 12.5px; }}
</style></head>
<body><main>
<h1>Factory KPIs</h1>
<p class="sub">Weekly, last {int(weeks)} weeks, built {built}. Trends, not targets: two developers make small samples.
Hover a point for its value; each chart has a table.</p>
{_legend(colors)}
<h2>Agent sessions</h2>
<p class="sub">By week the session started. Headless sessions are runs started by a program. Batch calls are left out (below).</p>
<div class="grid-cards">{s_cards}</div>
<h2>Session reviews</h2>
<p class="sub">Each agent session judged by a model from its digest, with reasoning you can check: open
<a href="reviews.html">the session reviews</a>.{weekly_link} These are the model's reading of the transcript, not the person's
experience. The lists count every struggle in the last {int(weeks)} weeks, not only the main one.</p>
<div class="grid-cards">{r_cards}</div>
<h2>Pull requests</h2>
<p class="sub">PRs linked to at least one session, by week opened. A session linked to several PRs splits its cost and attention evenly.</p>
<div class="grid-cards">{p_cards}</div>
<h2>Batch calls</h2>
<p class="sub">Headless sessions with no tool use: a program using the agent as a model API. Counted apart so they do not swamp the session KPIs.</p>
<div class="grid-cards">{b_cards}</div>
<h2>Deployments</h2>
<p class="sub">Dokploy deployments of services built from the repositories above, by week. Prod is a service deploying main, master or production whose name does not say dev, staging, test or preview; everything else is dev. In a monorepo, a service counts only the PRs that changed its watched folders. Dokploy keeps only a few recent deployments, so history is recorded hourly from the day recording began; earlier weeks are estimated from merges and have no failure or recovery data.</p>
<div class="grid-cards">{d_cards}</div>
</main></body></html>
"""


def write(out: Path = DEFAULT_OUT, weeks: int = 12, target: Path | None = None) -> Path:
    target = (target or out / "dashboard.html").expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render(out.expanduser(), weeks), encoding="utf-8")
    return target
