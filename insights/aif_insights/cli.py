"""`aif-insights`: collect agent transcripts from this machine into the archive.

    aif-insights setup                       (macOS: one-time, interactive)
    aif-insights collect [--config PATH] [--local DIR]
    aif-insights status  [--config PATH]
    aif-insights schedule launchd|cron [--config PATH] [--daily [--install]]
    aif-insights extract [--config PATH] [--local DIR] [--out DIR] [--cache DIR]
    aif-insights github  [--out DIR] [--cache DIR] [--repo OWNER/NAME ...]
    aif-insights kpis    [--out DIR] [--weeks N]
    aif-insights dashboard [--out DIR] [--weeks N] [--html PATH]
    aif-insights deploys [--config PATH] [--out DIR] [--no-fetch]
    aif-insights dokploy-key NAME [--stdin]  (macOS: store a panel's API key)
    aif-insights calibrate sample|digest|check|labels|run|report|consistency|key ...   (rubric calibration, A3)
    aif-insights review [--limit N]   judge each agent session with the rubric (A3)
    aif-insights weekly [--week 2026-W48] [--facts-only]   the weekly report and findings (A3)
    aif-insights changes             each shipped change's KPI before and after (L3)
    aif-insights daily               extract, PRs, review new sessions, the weekly report when due, the pages
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from aif_insights import __version__
from aif_insights.collect import Manifest, collect, manifest_path
from aif_insights.config import load
from aif_insights.setup import plist, run_setup
from aif_insights.store import LocalStore


def cmd_collect(args) -> int:
    cfg = load(args.config)
    store = LocalStore(args.local) if args.local else cfg.open_store()
    print(f"collecting for {cfg.user}@{cfg.machine} into {store.describe()}", flush=True)
    print("the first run processes your whole history and can take several minutes", flush=True)
    report = collect(cfg, store, progress=lambda m: print(m, flush=True))
    for line in report.lines():
        print(line)
    if cfg.dokploy:
        # Dokploy forgets old deployments, so record them on every run. A
        # failing panel is reported but never fails the transcript collection.
        from aif_insights.deploys import snapshot_all
        for line in snapshot_all({"dokploy": cfg.dokploy}, cfg.state_path / "deploys.json"):
            print(line, flush=True)
    return report.exit_code


def cmd_status(args) -> int:
    cfg = load(args.config)
    store = LocalStore(args.local) if args.local else cfg.open_store()
    manifest = Manifest(manifest_path(cfg, store))
    entries = manifest.entries.values()
    uploaded = sum(1 for e in entries if e.get("raw_key"))
    excluded = sum(1 for e in entries if e.get("excluded"))
    print(json.dumps({"user": cfg.user, "machine": cfg.machine, "store": store.describe(),
                      "files_uploaded": uploaded, "files_excluded": excluded}, indent=1))
    return 0


def cmd_schedule(args) -> int:
    exe = shutil.which("aif-insights") or "aif-insights"
    config = str(Path(args.config).expanduser()) if args.config else None
    if args.daily:
        from aif_insights.setup import DAILY_AT, DAILY_LABEL, daily_path, daily_plist, install_job

        log = Path.home() / "Library" / "Logs" / "aif-insights-daily.log"
        if args.kind == "cron":
            print(f"{DAILY_AT[1]} {DAILY_AT[0]} * * * PATH={daily_path()} {exe} daily >> {log} 2>&1")
            return 0
        text = daily_plist(exe, log, daily_path())
        if not args.install:
            print(text, end="")
            return 0
        error = install_job(DAILY_LABEL, text, Path.home())
        print(f"could not load the daily job: {error}" if error else
              f"daily job installed: runs `{exe} daily` at {DAILY_AT[0]:02d}:{DAILY_AT[1]:02d}, log {log}")
        return 1 if error else 0
    if args.kind == "cron":
        argv = [exe, "collect"] + (["--config", config] if config else [])
        # Hourly; the collector skips files still being written.
        print("17 * * * * " + " ".join(argv) + " >> ~/.local/state/aif-insights/cron.log 2>&1")
        return 0
    print(plist(exe, Path.home() / "Library" / "Logs" / "aif-insights.log"), end="")
    return 0


def cmd_extract(args) -> int:
    from aif_insights.derive import build

    try:
        cfg = load(args.config)
    except FileNotFoundError:
        if not args.local:
            raise
        cfg = None  # a local archive needs no config; nothing is excluded
    store = LocalStore(args.local) if args.local else cfg.open_store()
    report = build(store, out=Path(args.out), cache=Path(args.cache), workers=args.workers,
                   progress=lambda m: print(m, flush=True),
                   exclude_cwd=cfg.exclude_cwd if cfg else ())
    for line in report.lines():
        print(line)
    return 1 if report.failed else 0


def cmd_github(args) -> int:
    from aif_insights.github import build

    try:
        moves = load(args.config).moved_repos
    except FileNotFoundError:
        moves = ()  # no config: no repository has moved
    report = build(Path(args.out), Path(args.cache), extra_repos=args.repo or (),
                   progress=lambda m: print(m, flush=True), moves=moves)
    for line in _github_lines(report):
        print(line)
    return 1 if report["failed"] else 0


def _github_lines(report: dict) -> list[str]:
    return [f"repositories {report['repositories']}: {report['prs']} PRs, {report['linked_prs']} linked to sessions",
            f"links {report['links']} ({report['linked_by']['pr-link']} from pr-link records, "
            f"{report['linked_by']['branch']} by branch) covering {report['linked_sessions']} sessions",
            *[f"failed: {line}" for line in report["failed"]]]


def cmd_deploys(args) -> int:
    from aif_insights.deploys import build, snapshot_all

    cfg = load(args.config)
    history = cfg.state_path / "deploys.json"
    if not args.no_fetch:
        if not cfg.dokploy:
            print("no [[dokploy]] panels in the config: nothing to fetch")
        for line in snapshot_all({"dokploy": cfg.dokploy}, history):
            print(line, flush=True)
    report = build(Path(args.out), history)
    print(f"services {report['services']}: {report['recorded']} recorded deployments, "
          f"{report['estimated']} estimated from merges, {report['failed']} failed changes, "
          f"{report['shipped_prs']} PRs traced to the deployment that shipped them")
    if not report["file_lists"]:
        print("the PR table has no file lists, so monorepo services count every PR: "
              "rerun `aif-insights github` to add them")
    return 0


def cmd_dokploy_key(args) -> int:
    from aif_insights.deploys import KEYCHAIN_SERVICE

    return _store_key(args.stdin, args.name, KEYCHAIN_SERVICE, f"API key for Dokploy panel {args.name}")


def cmd_calibrate(args) -> int:
    from aif_insights import calibrate

    if args.step == "sample":
        report = calibrate.sample(args.user, args.n, args.seed, out=Path(args.out),
                                  cache=Path(args.cache), target=Path(args.dir),
                                  progress=lambda m: print(m, flush=True))
        low, mid, high = report["digest_chars"] or (0, 0, 0)
        print(f"{report['sessions']} sessions: "
              + ", ".join(f"{k} {v}" for k, v in sorted(report["by_group"].items())))
        print(f"digests {low:,} to {high:,} characters (median {mid:,}) in {report['dir']}")
        print(f"label them in {report['page']} (private data: keep it on this machine), "
              "then run `aif-insights calibrate labels <exported file>`")
        return 0
    if args.step == "digest":
        session = calibrate.load_session(Path(args.cache), args.agent, args.user, args.session_id)
        print(calibrate.digest(session))
        return 0
    if args.step == "check":
        report = calibrate.make_check(args.n, args.seed, Path(args.dir), round_=args.round, user=args.user,
                                      out=Path(args.out), cache=Path(args.cache),
                                      progress=lambda m: print(m, flush=True))
        print(f"round {report['round']}: {report['sessions']} interactive sessions: "
              + ", ".join(f"{k} {v}" for k, v in sorted(report["by_agent"].items())))
        if report["without_person"]:
            print(f"left out {report['without_person']} marked interactive with no message from you")
        print(f"answer them in {report['page']} (private data: keep it on this machine), "
              "then run `aif-insights calibrate labels <exported file>`")
        return 0
    if args.step in ("run", "report", "key", "consistency"):
        return _calibrate_models(args)
    report = calibrate.store_labels(Path(args.file), Path(args.dir))
    print(f"labelled {report['labelled']} of {report['expected']} sessions; stored in {report['stored']}")
    for problem in report["problems"]:
        print(f"  {problem}")
    return 0 if not report["problems"] else 1


def _calibrate_models(args) -> int:
    from aif_insights import assess

    if args.step == "key":
        return _store_key(args.stdin, "api-key", assess.KEYCHAIN_SERVICE, "Anthropic API key")
    if args.step == "run" and args.via == "claude-code":
        result = assess.run_claude_code(Path(args.dir), workers=args.workers, models=args.models,
                                        progress=lambda m: print(m, flush=True))
    elif args.step == "run":
        result = assess.run(Path(args.dir), wait=args.wait, models=args.models,
                            progress=lambda m: print(m, flush=True))
    if args.step == "run":
        if result["status"] != "ended":
            print(f"batch {result['batch_id']} is {result['status']}: rerun `aif-insights calibrate run` "
                  "later, or add --wait")
            return 0
        print("answers: " + ", ".join(f"{m} {n}" for m, n in result["answers"].items()))
        for line in result["failed"]:
            print(f"  failed: {line}")
        return 0
    if args.step == "consistency":
        c = assess.consistency(Path(args.dir), args.rubric or assess.PROMPT_VERSION)
        print(assess.format_consistency(c))
        return 0 if c["ok"] else 1
    print(assess.format_report(assess.report(Path(args.dir), args.rubric or assess.PROMPT_VERSION)))
    return 0


def _store_key(from_stdin: bool, account: str, service: str, what: str) -> int:
    import getpass

    from aif_insights import keychain

    if from_stdin:
        value = sys.stdin.readline().strip()
    elif not sys.stdin.isatty():
        print(f"there is no terminal here to type the {what} into without showing it: run this in "
              "Terminal, or pipe it in with --stdin", file=sys.stderr)
        return 2
    else:
        try:
            value = getpass.getpass(f"{what} (not shown): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\ncancelled; nothing stored", file=sys.stderr)
            return 130
    if not value:
        print("no key given; nothing stored", file=sys.stderr)
        return 1
    try:
        keychain.write(account, value, service=service)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"stored in the login Keychain as {service} / {account}")
    return 0


def cmd_kpis(args) -> int:
    from aif_insights.derive import batch_calls, format_table, kpis, pr_kpis

    columns, rows = kpis(Path(args.out), args.weeks)
    print("Agent sessions")
    print(format_table(columns, rows) if rows else "no sessions in that period")
    columns, rows = batch_calls(Path(args.out), args.weeks)
    if rows:
        print("\nBatch calls (headless, no tool use: a program using the agent as a model API)")
        print(format_table(columns, rows))
    try:
        columns, rows = pr_kpis(Path(args.out), args.weeks)
    except FileNotFoundError as exc:
        print(f"\nPRs: {exc}")
        return 0
    print("\nPull requests (by week opened; cost is Claude only, token-equivalent)")
    print(format_table(columns, rows) if rows else "no linked PRs in that period")
    from aif_insights.deploys import deploy_kpis
    try:
        columns, rows = deploy_kpis(Path(args.out), args.weeks)
    except FileNotFoundError:
        return 0
    print("\nDeployments (agent = environment; estimated = counted from merges before recording began)")
    print(format_table(columns, rows) if rows else "no deployments in that period")
    return 0


def cmd_dashboard(args) -> int:
    from aif_insights.dashboard import write

    path = write(Path(args.out), args.weeks, Path(args.html) if args.html else None)
    print(f"dashboard written to {path} (private data: keep it on this machine)")
    return 0


def cmd_review(args) -> int:
    from aif_insights import review
    from aif_insights.assess import DEFAULT_MODEL

    if args.consistency:
        from aif_insights import assess

        print(assess.format_consistency(review.consistency(Path(args.out))))
        return 0
    if not args.page_only:
        user = args.user
        result = review.review(Path(args.out), Path(args.cache), model=args.model, workers=args.workers,
                               limit=args.limit, user=user, long_only=args.long_only,
                               progress=lambda m: print(m, flush=True))
        print(f"sessions of {result['user'] or 'everyone'}"
              + (f"; removed {result['removed']} reviews outside that" if result["removed"] else ""))
        print(f"{result['sessions']} agent sessions: {result['assessed']} assessed now, "
              f"{result['unchanged']} unchanged since their last review, "
              f"{result['trivial']} with nothing to judge; {result['in_parts']} read in parts "
              f"({result['model']}, rubric {result['rubric']})")
        for line in result["failed"]:
            print(f"  failed: {line}")
        for line in result["unreadable"]:
            print(f"  unreadable: {line}")
        if args.model != DEFAULT_MODEL:
            print(f"{args.model}'s answers are kept for `review --consistency`; the table and page "
                  f"show {DEFAULT_MODEL}")
            return 0
    else:
        review.build_table(Path(args.out), args.model)
    path = review.write_page(Path(args.out), Path(args.html) if args.html else None, args.model)
    print(f"reviews written to {path} (private data: keep it on this machine)")
    return 0


#: Most sessions the daily job reviews, so one busy day cannot use up the
#: subscription unattended; the rest are reviewed the next day.
DAILY_REVIEW_LIMIT = 40


def cmd_daily(args) -> int:
    """extract, then the PRs, then the archive reconciliation, then review, then
    the weekly report when due, then the KPIs to Grafana, then the dashboard and
    review page.
    A failed step is reported and the pages are still rebuilt from what there is.
    The PRs come after extract, whose session table they link to, and before the
    weekly report, whose PR KPIs and repositories they feed."""
    from aif_insights import github, review
    from aif_insights.dashboard import write
    from aif_insights.derive import build

    out, cache, failed = Path(args.out), Path(args.cache), []
    stamp = lambda: datetime.now().astimezone().isoformat(timespec="seconds")  # noqa: E731
    print(f"== daily run {stamp()}", flush=True)
    try:
        cfg = load(args.config)
        report = build(cfg.open_store(), out=out, cache=cache, workers=args.workers,
                       exclude_cwd=cfg.exclude_cwd)
        for line in report.lines():
            print(line, flush=True)
        if report.failed:
            failed.append("extract")
    except Exception as exc:
        print(f"extract failed: {type(exc).__name__}: {exc}", flush=True)
        failed.append("extract")
    try:
        prs = github.build(out, cache, progress=lambda m: print(m, flush=True),
                           moves=load(args.config).moved_repos)
        for line in _github_lines(prs):
            print(line, flush=True)
        if prs["failed"]:
            failed.append("github")
    except Exception as exc:
        print(f"github failed: {type(exc).__name__}: {exc}"[:400], flush=True)
        failed.append("github")
    try:
        # The hourly collector records the deployments; this joins them to the
        # PRs just fetched, so the deploy KPIs don't age out of their window.
        from aif_insights import deploys

        dep = deploys.build(out, load(args.config).state_path / "deploys.json")
        print(f"deploys: {dep['recorded']} recorded, {dep['estimated']} estimated, "
              f"{dep['failed']} failed changes", flush=True)
    except Exception as exc:
        print(f"deploys failed: {type(exc).__name__}: {exc}"[:400], flush=True)
        failed.append("deploys")
    from aif_insights import reconcile

    if reconcile.credentials() is None:
        print("reconcile: skipped, no Grafana credentials", flush=True)
    else:
        try:
            for line in _reconcile_lines(reconcile.run(out), 7):
                print(f"reconcile: {line}", flush=True)
        except Exception as exc:
            print(f"reconcile failed: {type(exc).__name__}: {exc}"[:400], flush=True)
            failed.append("reconcile")
    try:
        result = review.review(out, cache, limit=args.limit, progress=lambda m: print(m, flush=True))
        print(f"review: {result['assessed']} assessed, {result['unchanged']} unchanged, "
              f"{len(result['failed'])} failed", flush=True)
        for line in result["failed"][:5]:
            print(f"  failed: {line[:300]}", flush=True)
        if result["failed"]:
            failed.append("review")
    except Exception as exc:
        print(f"review failed: {type(exc).__name__}: {exc}", flush=True)
        failed.append("review")
    from aif_insights import weekly

    label = weekly.due(out)
    if label:
        try:
            result = weekly.write(out, label)
            print(f"weekly report {label} written to {result['html']} ({result['proposals']} proposals, "
                  f"{result['findings']} findings)", flush=True)
        except Exception as exc:
            print(f"weekly report {label} failed: {type(exc).__name__}: {exc}"[:400], flush=True)
            failed.append("weekly")
    try:
        repo = load(args.config).issues_repo
    except Exception:
        repo = None  # no config: extract already reported it
    if repo:
        try:
            filed = weekly.file_issues(out, repo)
            if filed["status"] == "filed":
                print(f"weekly findings {filed['week']} filed to {repo}: {filed['summary']}", flush=True)
        except Exception as exc:
            print(f"filing weekly findings failed: {type(exc).__name__}: {exc}"[:400], flush=True)
            failed.append("issues")
    from aif_insights import grafana

    if grafana.credentials() is None:
        print("grafana: skipped, no OTLP credentials", flush=True)
    else:
        try:
            sent = grafana.push(out)
            print(f"grafana: sent {sent['points']} values of {sent['kpis']} KPIs", flush=True)
        except Exception as exc:
            print(f"grafana failed: {type(exc).__name__}: {exc}"[:400], flush=True)
            failed.append("grafana")
    try:
        print(f"dashboard written to {write(out, 12)}", flush=True)
        print(f"reviews written to {review.write_page(out)}", flush=True)
    except Exception as exc:
        print(f"pages failed: {type(exc).__name__}: {exc}", flush=True)
        failed.append("pages")
    print(f"== done {stamp()}" + (f" with failures: {', '.join(failed)}" if failed else ""), flush=True)
    return 1 if failed else 0


def cmd_weekly(args) -> int:
    from aif_insights import weekly

    try:
        result = weekly.write(Path(args.out), args.week, model=args.model, facts_only=args.facts_only)
    except (FileNotFoundError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.facts_only:
        print(f"facts for {result['week']} written to {result['facts']}; {result['findings']} findings")
        return 0
    print(f"weekly report {result['week']}: {result['proposals']} proposals, {result['findings']} findings")
    for note in result["notes"]:
        print(f"  note: {note}")
    print(f"written to {result['html']} and {result['md']} (private data: keep them on this machine)")
    return 0


def _reconcile_lines(rows: list[dict], days: int) -> list[str]:
    from aif_insights import reconcile

    lines = reconcile.table(rows[-max(days, reconcile.NEED_DAYS):]).splitlines()
    lines.append(reconcile.exit_test(rows)[1])
    gaps = [r for r in rows[-days:] if r["missing"]]
    for r in gaps:
        lines.append(f"  missing on {r['day']}: {', '.join(r['missing'][:10])}"
                     + (f" and {len(r['missing']) - 10} more" if len(r["missing"]) > 10 else ""))
    return lines


def cmd_reconcile(args) -> int:
    from aif_insights import reconcile

    try:
        rows = reconcile.run(Path(args.out), args.days)
    except (RuntimeError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    for line in _reconcile_lines(rows, args.days):
        print(line)
    return 0


def cmd_grafana(args) -> int:
    from aif_insights import grafana

    if args.dashboard:
        print(f"dashboard written to {grafana.write_dashboard(Path(args.dashboard))}: import it in Grafana "
              "(Dashboards, New, Import)")
        return 0
    try:
        if args.dry_run:
            for line in grafana.lines(grafana.snapshot(Path(args.out))):
                print(line)
            return 0
        result = grafana.push(Path(args.out))
    except (RuntimeError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"sent {result['points']} values of {result['kpis']} KPIs to Grafana")
    return 0


def cmd_changes(args) -> int:
    from aif_insights import changes

    try:
        rows = changes.measure(Path(args.out), registry=Path(args.registry))
    except (ValueError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    print(changes.table(rows))
    for r in rows:
        if r.get("note"):
            print(f"  {r['id']}: {r['note']}")
    return 0


def cmd_setup(_args) -> int:
    try:
        return run_setup()
    except (KeyboardInterrupt, EOFError):
        print("\nsetup cancelled")
        return 130


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aif-insights")
    p.add_argument("--version", action="version", version=f"aif-insights {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("collect", help="redact and archive new or changed transcripts")
    c.add_argument("--config")
    c.add_argument("--local", help="write to this directory instead of the configured store")
    c.set_defaults(func=cmd_collect)
    s = sub.add_parser("status", help="show what has been collected from this machine")
    s.add_argument("--config")
    s.add_argument("--local", help="report on a local preview directory instead")
    s.set_defaults(func=cmd_status)
    st = sub.add_parser("setup", help="set up this Mac: keys, config, hourly job (interactive)")
    st.set_defaults(func=cmd_setup)
    sc = sub.add_parser("schedule", help="print a launchd plist or cron line")
    sc.add_argument("kind", choices=["launchd", "cron"])
    sc.add_argument("--daily", action="store_true", help="the daily job (extract, review, dashboard)")
    sc.add_argument("--install", action="store_true", help="with --daily launchd: install and load it")
    sc.add_argument("--config")
    sc.set_defaults(func=cmd_schedule)
    from aif_insights.derive import DEFAULT_CACHE, DEFAULT_OUT
    ex = sub.add_parser("extract", help="rebuild the per-session table from the archive")
    ex.add_argument("--config")
    ex.add_argument("--local", help="read a local archive directory instead of the configured store")
    ex.add_argument("--out", default=str(DEFAULT_OUT), help="where the derived tables go")
    ex.add_argument("--cache", default=str(DEFAULT_CACHE), help="download cache")
    ex.add_argument("--workers", type=int, default=16)
    ex.set_defaults(func=cmd_extract)
    gh = sub.add_parser("github", help="fetch PRs and link them to sessions")
    gh.add_argument("--config")
    gh.add_argument("--out", default=str(DEFAULT_OUT))
    gh.add_argument("--cache", default=str(DEFAULT_CACHE))
    gh.add_argument("--repo", action="append", help="also fetch this repository (repeatable)")
    gh.set_defaults(func=cmd_github)
    kp = sub.add_parser("kpis", help="weekly KPIs per agent from the session table")
    kp.add_argument("--out", default=str(DEFAULT_OUT))
    kp.add_argument("--weeks", type=int, default=4)
    kp.set_defaults(func=cmd_kpis)
    db = sub.add_parser("dashboard", help="write a local HTML page of the weekly KPIs")
    db.add_argument("--out", default=str(DEFAULT_OUT))
    db.add_argument("--weeks", type=int, default=12)
    db.add_argument("--html", help="where to write the page (default: <out>/dashboard.html)")
    db.set_defaults(func=cmd_dashboard)
    from aif_insights.assess import DEFAULT_MODEL
    rv = sub.add_parser("review", help="judge each agent session with the rubric, and write its page")
    rv.add_argument("--model", default=DEFAULT_MODEL)
    rv.add_argument("--workers", type=int, default=3, help="parallel calls through Claude Code")
    rv.add_argument("--limit", type=int, default=None, help="judge at most this many sessions (newest first)")
    rv.add_argument("--long-only", action="store_true",
                    help="only sessions too long for one digest, which are read in parts")
    rv.add_argument("--consistency", action="store_true",
                    help="compare Sonnet and Opus on the long sessions both reviewed, and stop")
    rv.add_argument("--user", default=None, help="only this person's sessions (default: everyone's)")
    rv.add_argument("--page-only", action="store_true", help="only rebuild the table and the page")
    rv.add_argument("--out", default=str(DEFAULT_OUT))
    rv.add_argument("--cache", default=str(DEFAULT_CACHE))
    rv.add_argument("--html", default=None, help="where to write the page (default: derived/reviews.html)")
    rv.set_defaults(func=cmd_review)
    from aif_insights.weekly import WEEKLY_MODEL
    wk = sub.add_parser("weekly", help="write the weekly report and its findings")
    wk.add_argument("--week", default=None, help="ISO week such as 2026-W48 (default: the last complete week)")
    wk.add_argument("--model", default=WEEKLY_MODEL)
    wk.add_argument("--facts-only", action="store_true", help="write the facts and findings, no model call")
    wk.add_argument("--out", default=str(DEFAULT_OUT))
    wk.set_defaults(func=cmd_weekly)
    from aif_insights.changes import DEFAULT_REGISTRY
    ch = sub.add_parser("changes", help="each shipped change's KPI before and after it shipped")
    ch.add_argument("--registry", default=str(DEFAULT_REGISTRY), help="the TOML file of shipped changes")
    ch.add_argument("--out", default=str(DEFAULT_OUT))
    ch.set_defaults(func=cmd_changes)
    rc = sub.add_parser("reconcile", help="sessions Grafana saw against sessions archived (the A1 exit test)")
    rc.add_argument("--out", default=str(DEFAULT_OUT))
    rc.add_argument("--days", type=int, default=7, help="complete UTC days to measure (again)")
    rc.set_defaults(func=cmd_reconcile)
    gf = sub.add_parser("grafana", help="send the last 7 days' KPIs to Grafana Cloud (team totals)")
    gf.add_argument("--out", default=str(DEFAULT_OUT))
    gf.add_argument("--dry-run", action="store_true", help="print the values instead of sending them")
    gf.add_argument("--dashboard", metavar="PATH", help="write the Grafana dashboard JSON to PATH and stop")
    gf.set_defaults(func=cmd_grafana)
    dl = sub.add_parser("daily", help="extract, review new sessions, the weekly report when due, the pages (the daily job)")
    dl.add_argument("--config")
    dl.add_argument("--out", default=str(DEFAULT_OUT))
    dl.add_argument("--cache", default=str(DEFAULT_CACHE))
    dl.add_argument("--workers", type=int, default=16, help="download workers for extract")
    dl.add_argument("--limit", type=int, default=DAILY_REVIEW_LIMIT, help="most sessions to review")
    dl.set_defaults(func=cmd_daily)
    dp = sub.add_parser("deploys", help="record Dokploy deployments and join them to merged PRs")
    dp.add_argument("--config")
    dp.add_argument("--out", default=str(DEFAULT_OUT))
    dp.add_argument("--no-fetch", action="store_true", help="rebuild from the recorded history only")
    dp.set_defaults(func=cmd_deploys)
    dk = sub.add_parser("dokploy-key", help="store a Dokploy panel's API key in the Keychain")
    dk.add_argument("name", help="the panel's name in the [[dokploy]] config")
    dk.add_argument("--stdin", action="store_true",
                    help="read the key from standard input (a pipe) instead of asking")
    dk.set_defaults(func=cmd_dokploy_key)
    from aif_insights.calibrate import DEFAULT_DIR
    ca = sub.add_parser("calibrate", help="rubric calibration: sample, digest, labels")
    steps = ca.add_subparsers(dest="step", required=True)
    cs = steps.add_parser("sample", help="pick sessions, write digests and a labelling page")
    cs.add_argument("--user", required=True, help="whose sessions (as in the archive)")
    cs.add_argument("--n", type=int, default=30)
    cs.add_argument("--seed", type=int, default=1)
    cs.add_argument("--out", default=str(DEFAULT_OUT))
    cs.add_argument("--cache", default=str(DEFAULT_CACHE))
    cs.add_argument("--dir", default=str(DEFAULT_DIR))
    cd = steps.add_parser("digest", help="print one session's digest")
    cd.add_argument("agent", choices=["claude-code", "codex"])
    cd.add_argument("session_id")
    cd.add_argument("--user", required=True)
    cd.add_argument("--cache", default=str(DEFAULT_CACHE))
    cc = steps.add_parser("check", help="the short blind check: interactive sessions, two questions")
    cc.add_argument("--n", type=int, default=10)
    cc.add_argument("--seed", type=int, default=7)
    cc.add_argument("--dir", default=str(DEFAULT_DIR))
    cc.add_argument("--round", type=int, default=1,
                    help="2 or later: fresh interactive sessions from the archive, added to the set")
    cc.add_argument("--user", help="whose sessions (default: the set's)")
    cc.add_argument("--out", default=str(DEFAULT_OUT))
    cc.add_argument("--cache", default=str(DEFAULT_CACHE))
    cl = steps.add_parser("labels", help="check and store the labelling page's export")
    cl.add_argument("file")
    cl.add_argument("--dir", default=str(DEFAULT_DIR))
    cr = steps.add_parser("run", help="send the digests to the candidate models (one batch)")
    cr.add_argument("--wait", action="store_true", help="wait for the batch to finish")
    cr.add_argument("--via", choices=["batch", "claude-code"], default="batch",
                    help="the Message Batches API (API key) or Claude Code (subscription)")
    cr.add_argument("--workers", type=int, default=3, help="parallel calls with --via claude-code")
    cr.add_argument("--models", nargs="+", default=None, help="which candidate models (default: all three)")
    cr.add_argument("--dir", default=str(DEFAULT_DIR))
    cp = steps.add_parser("report", help="agreement of each model with the labels")
    cp.add_argument("--rubric", default=None, help="which rubric version's answers (default: the current)")
    cp.add_argument("--dir", default=str(DEFAULT_DIR))
    cn = steps.add_parser("consistency", help="do Sonnet and Opus agree as well as the baseline?")
    cn.add_argument("--rubric", default=None, help="which rubric version's answers (default: the current)")
    cn.add_argument("--dir", default=str(DEFAULT_DIR))
    ck = steps.add_parser("key", help="store an Anthropic API key in the Keychain")
    ck.add_argument("--stdin", action="store_true", help="read the key from standard input")
    ca.set_defaults(func=cmd_calibrate)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
