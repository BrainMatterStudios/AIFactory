# AIFactory roadmap

**Last updated:** 2026-12-20
**Supersedes:** the 2026-10-23 roadmap (0.3.1 → 0.8.0), which remains in git
history. The analysis behind this revision is in
[REVIEW-2026-11.md](REVIEW-2026-11.md). Pull request numbers on this page refer to
the project's earlier internal repository.

## Direction

The 0.x factory relayed each issue through a chain of persona agents, schemas,
gates and digest-bound approvals. That design suited weaker models. With
current frontier models it is slow, and it is no longer used. The new
direction:

1. **Go lean now.** Retire the 0.x machinery straight away, with no
   head-to-head comparison (decided 2026-11-20). Build a lean factory: one
   strong agent session per issue, gates enforced by the platform (CI, branch
   rulesets, native agent permissions), one independent review, and a human
   merge and deploy.
2. **Measure in parallel.** Collect every agent session (Claude Code, Codex,
   CI), find where agents struggle, and track throughput and SDLC KPIs. Build
   this as a standalone analytics module in this repository: the factory's
   self-improvement loop. The lean factory and analytics are built side by
   side, and neither waits for the other.
3. **Close the loop.** Weekly findings become small changes to the factory's
   configuration (CLAUDE.md, AGENTS.md, skills, hooks, settings), and the next
   weeks' data confirms or refutes each one.

## Principles (kept, restated)

- **The human owns what cannot be undone:** production releases, scope of
  large features, and policy. Everything else may run unattended.
- **Gates are code, but preferably someone else's code.** Use CI, branch
  rulesets, CODEOWNERS and agent permission settings before writing our own
  enforcement.
- **Every stage must earn its place in the data.** A stage that does not
  measurably improve reliability, cost, or human attention is removed. Every
  stage is re-checked when models change.
- **Analytics is an observer with no authority.** It never approves, blocks, or
  merges. It files or updates issues, and humans decide.
- **Lean by default.** A one-page brief beats a 2,000-line plan. One session
  beats a relay of handoffs. If a design document needs more than two pages,
  the scope is too big.

## Sequence

Two tracks run in parallel after phase 0. Week targets are approximate and
come from scope estimates, not commitments.

| Phase | Track | Theme | Primary result | Exit criterion | Target |
|---|---|---|---|---|---|
| **0** | — | Start | Retention raised, telemetry on, history backed up, `v0.3-archive` branch created | Both machines exporting OTel to Grafana Cloud | **Mostly done:** open items are listed below |
| **L1** | Lean | Retire | Old machinery removed from `main`; slim CLI | `main` holds only kept modules; CI green | **Done** (merged in #18) |
| **L2** | Lean | Lean factory v1 | One-session-per-issue dispatcher, platform gates, cross-vendor review, human merge | First 5 real issues through it end to end | **In progress, the next focus:** `factory dispatch` built, Codex app chosen as reviewer; no real issue has gone through it yet. Next: bot identity, first real issue run by hand, then the dispatcher on the VPS and the rest of the first 5 issues |
| **A1** | Analytics | Collect | Redacted transcripts from both machines and both agents land in the bucket every night | 7 consecutive days with ≥99% of sessions archived (reconciled against OTel `session.count`) | **In progress:** collector running hourly on both laptops; the reconciliation job (`aif-insights reconcile`, in the daily job since 2026-12-01) measures the exit test for Claude Code. The test is not passed yet: a resumed session gets a new runtime id, so it is wrongly counted as missing. Next: match those ids, and warn when a machine stops uploading |
| **A2** | Analytics | Extract and join | Deterministic signals, Parquet/DuckDB store, session↔PR↔CI↔deploy joins, KPI dashboard | Dashboard shows the core KPIs; 10 spot-checked joins correct | **Mostly done:** session table, PR links (10 of 10 checked), deploy KPIs, wait KPI, local dashboard, daily job on one Mac, Codex PR links (from `gh pr create` output and the recorded git remote, 2026-12-01), KPIs sent daily to Grafana Cloud with an importable dashboard (2026-12-01). Open: VPS job |
| **A3** | Analytics | Diagnose | Rubric pass on every session, weekly synthesis report and deduped issues | Sonnet and Opus agree at or above the consistency baseline; first weekly report filed | **Built:** every session reviewed with reasoning, long sessions judged by Opus, the weekly report with proposals and findings (first: 2026-W47, written 2026-11-29), and the daily job files its findings as deduped issues (#42; first five filed 2026-11-29). Open: the weekly spot checks |
| **L3** | Both | Closed loop | Weekly proposals become config PRs, with each change's KPI effect tracked | 3 changes shipped with measured before/after | **In progress:** 2 of 3 changes shipped and measured. One made no clear difference and one looks worse, so it needs a decision: fix it or revert it |

Every session from day one is collected, including those run through the
lean factory. The first weeks of data are therefore the lean factory's own
baseline. No separate comparison against the old factory is planned.

## Phase 0: stop the bleeding (this week)

- [ ] **Raise transcript retention now** on both machines: `cleanupPeriodDays`
      (the default deletes sessions after 30 days). Then copy
      `~/.claude/projects` and `~/.codex/sessions` to the bucket or an
      encrypted disk as-is. These are the history that the first analytics
      runs work from.
- [ ] Enable Claude Code OTel to Grafana Cloud through **Enterprise managed
      settings**, not a repo `.claude/settings.json`, where the variables are
      ignored. Turn on metrics and logs, set
      `OTEL_METRICS_INCLUDE_REPOSITORY=true`, and leave content flags off.
- [ ] Enable Codex OTel export (verify the `[otel]` config against OpenAI's
      docs first).
- [ ] Create an Enterprise Analytics API key (primary owner) and request
      Compliance API access, so A1 can compare it with laptop sync.
- [ ] Agree the privacy rules: redaction before storage, a client-repository
      exclusion list, mutual read access, and KPIs that are not a personal
      leaderboard.
- [x] Create the `v0.3-archive` branch at `main` (`71a64ac`), done
      2026-11-21. It is the only copy of the 0.x machinery after L1, and an
      active ruleset protects it.
- [x] Protect `main` with an active ruleset.
- [ ] Set up the lean factory's bot identity: a GitHub App or fine-grained
      token with contents and PR write access, no merge or admin rights.
- [x] Protect `develop`, the branch agent PRs target: an active ruleset with
      the same rules as `main` (2026-11-24).
- [x] One approval is required on `main` and `develop` (the "Review approval"
      ruleset). Repository admins may skip it when merging a PR, so either
      maintainer can merge without waiting for the other; required checks
      still apply to admins (2026-11-24). Revisit once the bot identity
      exists.

## L1: retire the old machinery (week 1)

- In one PR, remove `build/`, `execution/`, `core/design/`,
  `core/contracts/`, `core/approvals.py`, `analyzers/`, `trace/`, the persona
  catalog, release readiness, and their tests and docs (including
  `docs/superpowers/`).
- Keep:
  - `loop/` (verify, harvester, collectors, ratchet, security, spend);
  - `adapters/`;
  - `core/governance.py` (kill switch, budget, prod-ref ceiling);
  - `core/publication.py` (secret and public-content scanner);
  - `core/config.py`;
  - `core/orchestrate/classify_tier`.
- Slim `cli.py` to `init`, `doctor`, `observe`, `pickup`, `schedule`, and the
  new `dispatch`.
- Rewrite README and KNOWN_ISSUES for the new shape. Keep the candour, drop the
  machinery history; the archive branch holds it.
- Expected result: roughly 6 to 8K source lines, down from about 66K.
- Done after the L1 merge: the retired security-control exemptions were
  removed from `public-content-policy.json` and `core/publication.py`.

## L2: lean factory v1 (weeks 2–3)

**Status (2026-11-24):** `factory dispatch` is implemented and tested against
real git. `develop` is protected. The cross-vendor review is the ChatGPT Codex
GitHub app, already installed on the organization: it reviews PRs on the
ChatGPT plan, so no OpenAI API key or workflow is needed (decided 2026-11-24;
the API-key workflow from #24 was removed). Automatic reviews are already on
for this repository, and a test review on #25 completed. Remaining: deploy
the dispatcher on the VPS, the bot identity (phase 0), and the first 5 real
issues.

Claude Code's `/ship` command (v2.1.330) was checked on 2026-11-24 and is not
adopted. It runs only from a typed command in an interactive terminal, not
from `claude -p`, so the dispatcher cannot use it. It acts under the
operator's own GitHub login and pushes fixes without the dispatcher's re-test
and secret scan. Its review is Claude's own, not another vendor's. It remains
useful for a human-driven PR.

- **Intake:** observe loops (production through the fleet agent, the factory
  through analytics) file deduped issues. A human adds the `ready` label.
- **Dispatch:** `factory dispatch` runs on the VPS through Dokploy, or as a
  GitHub Action. It starts **one** agent session per ready issue in the
  agent's native sandbox, with the bot identity's least-privilege
  credentials. The agent plans, implements, runs tests, and opens a PR into
  the dev branch. Claude Code headless is the default; Codex `exec` is a
  configuration choice.
- **Scope gate:** when `classify_tier` says "large feature", the agent posts a
  short plan and waits for a human approval label. That is the only pause.
- **Gates:**
  - CI runs tests, lint, and the secret and public-content scan;
  - one independent review by the other vendor's model, through the Claude
    Code GitHub Action or the Codex GitHub app's review;
  - the `main` ruleset;
  - the bot cannot merge, administer, or deploy.
- **Release:** a human merges to `main` and triggers the Dokploy deploy. The
  ceiling is unchanged.
- **Telemetry from day one:** dispatched sessions export OTel and upload their
  transcripts, so analytics sees them like any interactive session.
- **Per-repository config:** CLAUDE.md, AGENTS.md, skills and hooks are the
  factory's tunable surface, and the closed loop edits them.

## A1: Collect

**Status (2026-11-24):** decided: Cloudflare R2, with machine sync as the
primary source and the Compliance API as a backfill and weekly completeness
check. The collector (`insights/`, `aif-insights collect`) runs hourly on both
laptops and uploads to R2. Redaction was hardened twice (encoded secrets with
slashes, and blobs with plain stretches). The Codex parser was checked against real files, which Codex stores compressed (`.jsonl.zst`); collecting them merged
in #23. Remaining: the VPS install and the Compliance API backfill.

**Reconciliation (2026-12-01):** `aif-insights reconcile` compares the Claude
Code session ids Grafana saw each UTC day (from the OTel logs) with the
archived sessions, and the daily job runs it. Grafana holds Claude Code logs
from 2026-11-26. The first run found every session archived on each day
except 2026-11-27, whose gaps were the session review's own `claude -p`
calls, which keep no transcript; those calls are now labelled and left out.
Codex is not reconciled, because its telemetry also names internal threads
with no transcript of their own.

- Package `insights/` (Python `aif_insights`, with its own `pyproject.toml`,
  installed separately). It must **not** import `software_factory`, enforced by
  an import-boundary test.
- Sources:
  1. A machine agent for Claude Code and Codex is the primary source. It runs on
     a schedule through launchd or cron, uploads anything new or changed, and
     keeps a manifest of uploaded files with their hashes. A `SessionEnd` hook
     is only a fast path.
  2. The **Compliance API** backfills older Claude Code history and checks
     completeness weekly.
  3. CI and headless runs: upload `~/.claude/projects` as a workflow artifact or
     straight to the bucket at job end. Cloud sessions are captured where
     possible; document what is out of reach.
- Redact before storage. Reuse the secret patterns in `core/publication.py`
  plus an entropy check. Count every redaction, and never drop a whole record
  silently.
- Bucket layout and Grafana cardinality rules: REVIEW §3.3.
- Reconciliation job: compare sessions archived against OTel `session.count`
  per user per day and alert on gaps.

## A2: Extract and join

**Status (2026-11-24):** split in two. **A2a** (sessions and deterministic
signals, no joins) is built: `aif-insights extract` turns the whole archive
into one row per session in under a minute, and
`aif-insights kpis` prints the session-only KPIs. It was spot-checked by hand
on 10 random sessions, on every flagged correction (about two in three real), and on
samples of detected test runs. **A2b** (session↔PR links, the PR-based KPIs
and a local dashboard) is built: `aif-insights github` reads the PRs of every
repository sessions linked to and links them to sessions, from
Claude Code's own `pr-link` records. 10 random links were checked against
GitHub's REST API (head branch, merge time, first CI result, link inside the
session): 10 of 10 correct. `aif-insights dashboard` writes the weekly trends
to one local HTML page. Deploy metrics are built: `aif-insights deploys`
records Dokploy deployments hourly (Dokploy itself keeps only the last 11 per
service), keeps the services built from session repositories, traces merged
PRs to the deployment that shipped them, and estimates earlier weeks from
merges. Grafana panels (2026-12-01): `aif-insights grafana` sends the core
KPIs over the last 7 days, as team totals, to Grafana Cloud every day, and
writes a dashboard to import; per-session log lines to Loki were left out,
since the archive and the local pages already hold them. Still open: the VPS
job. Codex PR links were added on 2026-12-01: Codex writes no `pr-link`
records, so the PR URL a successful `gh pr create` printed counts as one, and
branch matching uses the git remote Codex records instead of the folder name
(before, 1 Codex session was linked; after, 20. Every `gh pr create` link was
checked against its PR's timing, and 5 against the transcript). Headless sessions
with no tool use (programs that use Claude Code as a model API) are now a separate "batch call" kind, reported as
calls and cost and left out of the session KPIs.

**Wait for a person (2026-11-29):** the session table records how long the
agent waited before a person woke it (10 minutes to 8 hours), and the weekly
KPI is hours waiting per active hour. **Daily job:**
`aif-insights daily` (launchd, 06:30) rebuilds the table, reviews new sessions
(at most 40 a day) and rewrites the pages.

- `normalize()` turns each agent's format into one `Session` schema. Parsers
  are version-tolerant: unknown record types are counted and reported.
- `extract()` computes deterministic signals: interrupts, corrections, tool
  errors by class, retry and test loops, test outcomes, shape, cost, and
  subagent share.
- `Joiner` stores session ↔ commit ↔ PR ↔ CI run ↔ Dokploy deploy as weighted
  edges. KPIs are computed from the edges.
- Outputs:
  - Parquet under `derived/`, queryable with DuckDB;
  - metrics to Grafana Cloud;
  - per-session log lines to Loki.
- **Core KPIs:**
  - cost per merged PR (token-equivalent);
  - first-pass CI rate;
  - rework rate;
  - correction loops per session;
  - human attention per merged PR;
  - abandoned-session rate;
  - autonomy span;
  - DORA (lead time, deploy frequency, change-fail rate, MTTR), as trends.

  Definitions are in REVIEW §4.1.
- Run it as a scheduled container on the VPS through Dokploy, the same pattern
  as the fleet-monitoring agent.

## A3: Diagnose

- `digest()` builds a compact session timeline. The LLM never sees raw
  transcripts.
- **Status:** built. `aif-insights calibrate sample` builds session digests
  and a local labelling page for 30 sessions; `calibrate run` sends them to
  the three models in one batch and `calibrate report` compares. Reference
  labels made from fuller evidence count only after a blind human check on 10
  of the 30. The first set is one developer's sessions only, until both agree
  on reading each other's.
- The rubric v0 is in REVIEW §4.2. It returns structured JSON through
  `output_config.format`, sent through the Message Batches API.
- **Calibration before trust:** hand-label 30 sessions and compare Haiku 5.5,
  Sonnet 5.5 and Opus 5.5. Pick the cheapest model with ≥90% agreement on
  outcome and ≥75% on primary struggle category. Default to Sonnet 5.5 until
  then. At this volume the difference is about $2 versus $40 versus $80 a
  month, so accuracy decides.
- **Calibration result (2026-11-28): the human bar is dropped.** A person
  answered two questions (outcome, main struggle) from memory on 20
  interactive sessions in two rounds; round 2 was fresh sessions, not used to
  tune the rubric. No model came near the bar. The best was Sonnet, at 70% on
  outcome and 50% on main struggle in round 2, and only 80% even on
  "completed or not". The person judged how a session felt: whether it cost
  them time, and whether they were satisfied afterwards. The transcript shows
  neither. Sonnet and Opus agreed with each other on 90% of outcomes and 70% of
  primary struggles (rubric v1, 40 sessions). The owner decided to rely on the
  model's reading of the transcript, with its reasoning shown so any judgement
  can be checked. The guard is now consistency: `calibrate consistency`
  compares Sonnet with Opus on the 40 calibration sessions after every rubric
  change and flags a drop below that baseline.
- **Status (step 3):** `aif-insights review` judges every agent session with
  Sonnet 5.5 through Claude Code. The rubric is v2: reasoning, plus the
  timeline lines behind the outcome and each struggle. A session is judged
  again only when it continued or the rubric changed. The dashboard has a
  Session reviews section, and `reviews.html` shows each session's reasoning
  linked to its digest. It covers both developers' sessions, at the owner's
  request (2026-11-28); the calibration set stayed one developer's.
- **Long sessions are read in parts:** about 15% of sessions were too long for
  one digest and lost their middle, often where the struggles were. Such a
  session is now read in parts of one digest each: a call per part writes
  notes, with line numbers counted across the whole session, and a last call
  judges it from the opening, the notes and the closing, with the same rubric.
  `review --consistency` checks this path, with Opus answering the same long
  sessions, against the two-model baseline.
- **A long session's main struggle is not a reliable measure.** On 10 long
  sessions Sonnet and Opus named the same main struggle 3 times in 10, both when
  the middle was dropped and when it was read in parts (2026-11-28). Reading in
  parts did help them see the same struggles: one model's main struggle was in
  the other's list 7 times in 10, up from 4. So a long session now lists at most
  its 3 costliest struggles, ranked by the clock time each took, and the
  dashboard counts every struggle listed rather than the main one.
- **Opus makes the final judgement of a long session.** With the cap the two
  models agreed on the main struggle 6 times in 10, but on the outcome still
  7 in 10. Opus kept the same outcome on all 10 sessions read whole or in parts
  while Sonnet changed 2, so Sonnet writes the part notes and Opus judges.
  Judging from Sonnet's notes, Opus kept the outcome it gave the whole digest
  9 times in 10. The consistency check of long sessions has Opus write the
  notes too, so it measures how much the verdict depends on the notes. (A check
  with Sonnet as the judge only measured Sonnet again: 6 in 10.)
- Weekly synthesis runs on Opus 5.5 over the week's aggregates. It
  produces:
  - a report;
  - 3 to 5 proposals, each naming the KPI it should move;
  - findings in the `{name, verdict, evidence}` collector shape, filed through
    the existing harvester, so a recurring struggle updates one issue instead
    of creating a new one.
- **Status (step 4, 2026-11-29):** built. `aif-insights weekly` gathers the
  numbers without a model, including about how many minutes of work each
  struggle took by the clock (waits of 10 minutes or more left out), and one
  Opus call writes the report (about 30 seconds, $0.16 at list price). The
  daily job writes it for the last complete week when it is missing. Which
  struggles become findings is decided from the numbers, not the model: at
  least 30 minutes this week and 3 sessions over 5 weeks. The factory reads
  them through `software_factory.loop.findings`.
- Weekly spot check: a human reads 5 random sessions' reasoning against their
  digests. The aim is to catch misreadings, not to score agreement. Each
  report lists the 5, linked to the review page.

## L3: closed loop (from week 6)

**Status (2026-11-29):** the measuring side is built. A person lists each
shipped change in `~/.config/aif-insights/changes.toml` (repository, KPI, ship
date, PR). `aif-insights changes` and the weekly report's "Shipped changes"
section show the KPI over the 4 weeks before it shipped and since, with the
counts behind each number, and a verdict: better, worse, about the same, or
too early (under a week, or fewer than 5 PRs or sessions). PR KPIs count that
repository's PRs; session and review KPIs count the sessions linked to it. The
report now names the repositories a costly session's PRs went to. The
figures stay in the local report.

**Update (2026-12-20):** two changes have shipped and been measured. A local CI
run before pushing made no clear difference to first-pass CI. A merge guard
looks worse on lead time, so it is due a fix or a revert. Findings are filed as
issues in a private repository, because they can name other projects.

- Each accepted weekly proposal becomes a small config PR: CLAUDE.md,
  AGENTS.md, a skill, a hook, a settings change, or a dispatcher tweak.
- Each PR names the KPI it should move. The weekly report tracks before and
  after for every shipped change, and reverts changes that don't help.

## Not doing (explicitly retired)

- Any head-to-head comparison against the old factory (decided 2026-11-20).
- 0.3.1 sandbox backend, `factory eval`, PyPI publication under a new name.
- 0.4.0/0.4.1 quality obligations, exploratory tester, judge calibration.
- 0.5.0 Review Canvas. 0.6.0 managed adoption. 0.7.0 governed evolution, now
  replaced by L3. 0.8.0 portable knowledge.
- The containment track (Lima, Leash, pnpm staging, graduated autonomy
  levels). Native agent sandboxes and platform permissions cover it.

These can return only if the analytics data shows a specific problem that the
lean design fails to handle.

## Open decisions

1. ~~Compliance API or laptop sync for Claude Code.~~ Decided 2026-11-21:
   machine sync is primary; the Compliance API backfills older history and
   checks completeness weekly.
2. ~~Bucket provider.~~ Decided 2026-11-21: Cloudflare R2.
3. **Which vendor implements and which reviews?** Start with Claude Code
   implementing and Codex reviewing. Revisit after 4 weeks of A2 data on
   rework and first-pass CI.
4. ~~Whether to keep the repository public.~~ Private from 2026-11-28; to be
   published from a clean copy once the owner approves it (2026-12-20).
   Transcripts and derived data stay off GitHub either way, and the
   public-content check runs on every change.
