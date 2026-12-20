# aif-insights

Collects AI coding-agent transcripts from a machine, redacts them before they
leave it, and archives them with a per-session summary in Cloudflare R2. This
is phase A1 of the [roadmap](../docs/ROADMAP.md): the data that later phases use
to find where agents struggle and to measure the factory.

It does not import `software_factory` and can be installed on its own.

## What it collects

| Agent | Location | Status |
|---|---|---|
| Claude Code | `~/.claude/projects/<project>/<session>.jsonl`, plus subagents in `<session>/subagents/agent-<id>.jsonl` | Parser tested on real transcripts |
| Codex | `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`, or `.jsonl.zst` once Codex compresses it | Parser checked against real files |

The scheduled job does not see `CLAUDE_CONFIG_DIR`, so it reads only the default
`~/.claude`. If you run other Claude Code accounts with their own config folder,
list those folders in the config, and their sessions are collected under the
same user: `extra_claude_roots = ["~/claude-work-account"]`.

Files still being written are skipped until they have been quiet for
`quiet_minutes`. A session that grows later is uploaded again as a new object:
the archive only ever adds objects, so an R2 bucket lock on `raw/` works.

## What leaves the machine

Every JSONL line is parsed and every string is redacted before upload:

- named credential formats: GitHub, Anthropic/OpenAI/Groq, AWS, Slack, Stripe,
  Google, npm, SendGrid, Cloudflare, JWTs, private keys, passwords in DSNs,
  bearer tokens;
- `KEY=value` and `"key": "value"` assignments whose name looks secret
  (`password`, `secret`, `api_key`, `access_token`, …), quoted or not;
- long random-looking tokens (mixed case and digits, high entropy). Git SHAs,
  digests and UUIDs are kept;
- embedded base64 images and documents, and opaque thinking signatures, are
  dropped.

Sessions that touch a folder matching `exclude_cwd` are never uploaded, and
neither are their subagents. While an exclusion list is set, a file with no
known working directory is held back too. The per-session index is built from the redacted text, so it can't carry a secret
either. Redaction is broad but pattern-based, so treat the bucket as sensitive
anyway: private, and readable only by the worker and the two of you.

## Archive layout

```
raw/{agent}/{user}/{yyyy}/{mm}/{dd}/{session}/{part}.{digest}.jsonl.gz
index/{agent}/{user}/{yyyy}/{mm}/{dd}/{session}/{part}.{digest}.json
```

`part` is `session` or `agent-<id>` for a subagent. The index object holds the
summary (title, working directory, branches, models, prompts, tool calls and
errors, interrupts, tokens, cost, lines changed), the redaction counts, and the
machine and user it came from.

## Set up a Mac (one step)

Have ready: your R2 account ID, the bucket name, and the Access Key ID and
Secret Access Key of an R2 API token scoped to that bucket with "Object Read &
Write". Then paste:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/BrainMatterStudios/AIFactory/main/insights/install.sh)"
```

The script installs pipx (via Homebrew) if needed, installs `aif-insights`, and
runs `aif-insights setup`. Setup asks for your name, account ID, bucket, the two
keys (typed hidden), and the folders that must never be uploaded. Have that list
ready, because the first upload starts as soon as setup finishes. It then:

- stores the keys in your login Keychain. They never go in a file;
- writes `~/.config/aif-insights/config.toml` (no secrets);
- sets `cleanupPeriodDays` in `~/.claude/settings.json`, so Claude Code stops
  deleting transcripts after 30 days;
- checks the R2 connection with a small test upload under `health/`;
- installs an hourly launchd job and starts it. The first run uploads your
  existing history in the background, which can take a while;
- installs a daily job (06:30) that runs `aif-insights daily`: it rebuilds the
  session table, fetches new PRs and links them to sessions (as
  `aif-insights github` does, with the `gh` login), checks that every session
  Grafana saw was archived (as `aif-insights reconcile` does; skipped without
  Grafana credentials), reviews new or changed sessions (at most 40 a day, through
  Claude Code on your subscription), writes the weekly report when last week's
  is missing (so on Mondays, or the first run after), sends the KPIs to Grafana
  (as `aif-insights grafana` does; skipped without credentials), and rewrites the dashboard
  and review page. A failed step is logged and the pages are still rebuilt. Its log is
  `~/Library/Logs/aif-insights-daily.log`.

To add only the daily job to a Mac that is already set up:
`aif-insights schedule launchd --daily --install`. It runs with a PATH that
includes the folder of `claude`, which launchd would not otherwise find.

Progress is in `~/Library/Logs/aif-insights.log`; `aif-insights status` shows
the totals. Re-running setup is safe, and keys already in the Keychain are
reused.

If you already have `aif-insights` installed, `aif-insights setup` alone does
the same. To preview what would be uploaded without touching R2:
`aif-insights collect --local ~/aif-insights-preview`.

To change the exclusions later, re-run setup or edit `exclude_cwd` in the config,
for example `exclude_cwd = ["*/clients/acme/*"]`. That pattern covers the folder
itself and everything below it. Adding a pattern does not delete what was already
uploaded.

On Linux or the VPS, put the keys in `AIF_R2_ACCESS_KEY_ID` and
`AIF_R2_SECRET_ACCESS_KEY` and use `aif-insights schedule cron`.

## Archive reconciliation (phase A1)

`aif-insights reconcile [--days 7]` checks that every Claude Code session
reached the archive. Claude Code's telemetry reaches Grafana Cloud with the
session id on every event; for each complete UTC day, the ids Grafana saw are
compared with the session table, and the share archived is printed with the
missing ids. The A1 exit test passes after 7 consecutive days at 99% or more.

- A session Grafana saw in the last two hours is still in progress (the
  collector waits until a transcript is quiet) and is not counted as missing.
- Results are kept in `derived/reconcile.json`, because Grafana Cloud keeps
  logs for about two weeks. Each run measures the last days again, so a late
  upload fills its gap.
- The session review's own `claude -p` calls keep no transcript; they carry the
  telemetry label `aif.purpose=review` and are left out.
- Codex is not reconciled: its telemetry also names internal threads that never
  get a transcript of their own.

It needs a read-only Grafana service account token (Viewer). Put it and the
stack URL in the Keychain, or in `AIF_GRAFANA_TOKEN` and `AIF_GRAFANA_URL`:

    security add-generic-password -U -s aif-insights-grafana -a url -w https://<stack>.grafana.net
    security add-generic-password -U -s aif-insights-grafana -a token -w <token>

## Sessions and KPIs (phase A2)

`aif-insights extract` reads the archive back and writes one row per session
(a parent with its subagents) to Parquet, queryable with DuckDB. It needs the
`analytics` extra (`pip install 'aif-insights[analytics,r2]'`) and the same R2
keys, which can read as well as write.

```bash
aif-insights extract          # rebuild ~/.local/share/aif-insights/derived/sessions
aif-insights kpis --weeks 4   # weekly KPIs per agent, interactive vs headless
```

Only the largest upload of each part is read, and downloads are cached in
`~/.cache/aif-insights`, so a rebuild fetches only new objects. Output stays on
the machine. The table holds counts, times, tokens, cost, and the session's
folder and branches, never message text.

Every signal is a fixed rule with no model call. The rules are listed at the top
of `aif_insights/signals.py`, so a spot check can test them. Known limits:

- corrections are found by opening phrases ("no", "that's wrong", "revert"),
  an uncalibrated heuristic;
- most Codex script calls don't record an exit code. Their commands count, but
  pass or fail is known only for tests whose output has a summary line;
- Codex cost is left empty: Codex records none, and OpenAI's prices for these
  models aren't verified here. Claude Code cost is the figure it writes itself;
- projects are named after the working folder, with agent worktrees mapped back
  to their repository;
- a headless session that made no tool call is a **batch call**: a program
  using the agent as a model API. Batch
  calls are reported apart, as calls and cost per week, and left out of the
  session KPIs, which they would otherwise swamp;
- human attention is an estimate: for each prompt, the time since the agent's
  last record, capped at 5 minutes (1 minute for the opening prompt). Reading
  a long answer or reviewing a PR on GitHub is not seen;
- **wait for a person** is how long the agent sat idle before a person woke it
  (a prompt, an interrupt, or an answer to its question), measured from the
  agent's own last message, tool call or tool result, so system records in
  between don't hide it. Waits of 10 minutes to 8 hours count; shorter ones are
  reading and typing, longer ones a night away. The KPI is hours waiting per
  hour of active time. Active time also includes the person's reading and
  typing, so it reads lower than a count of the agent's own busy time would.

```sql
-- example: sessions with a failing-test loop, last 14 days
SELECT agent, project, session_id, test_loops, corrections
FROM read_parquet('~/.local/share/aif-insights/derived/sessions/*/*.parquet',
                  hive_partitioning = true)
WHERE test_loops > 0 AND dt >= current_date - 14;
```

## KPIs in Grafana (phase A2)

`aif-insights grafana` sends the core KPIs over the last 7 complete UTC days to
Grafana Cloud, and the daily job runs it after the weekly report (skipped
without credentials). They go as two OpenTelemetry gauges, `aif_kpi` and its
sample size `aif_kpi_samples`, labelled `kpi`, `agent`, `mode`, `repo` and
`env` ("all" where not split). The formulas are those of the KPI queries.

- Team totals only: no person, no session id, no transcript text.
- Grafana's metric store takes only recent samples, so its panels start on the
  first day it runs; the local dashboard keeps the full history.
- `--dry-run` prints the values instead of sending them.
- `--dashboard PATH` writes the dashboard (19 panels, with agent, mode,
  repository and environment pickers) to import in Grafana: Dashboards, New,
  Import.

It sends through the same OTLP gateway and write-only token as Claude Code's
telemetry. Put them in the Keychain (service `aif-insights-otlp`, accounts
`endpoint` and `headers`, the values of `OTEL_EXPORTER_OTLP_ENDPOINT` and
`OTEL_EXPORTER_OTLP_HEADERS`), or in `AIF_OTLP_ENDPOINT` and `AIF_OTLP_HEADERS`.

## Pull requests and the dashboard (phase A2b)

`aif-insights github` fetches the PRs of every repository a session linked
to, then writes `derived/prs.parquet` and `derived/links.parquet`. It reads
with your `gh` login (or `GITHUB_TOKEN`) at run time and stores no token. It
fetches only metadata: dates, branch names, changed file paths, review times
and CI results. Answers are cached in `~/.cache/aif-insights/github`, so a
rerun asks only for PRs updated since.

```bash
aif-insights extract     # first: the session table
aif-insights github      # PRs and session <-> PR links
aif-insights kpis        # session KPIs, then PR KPIs
aif-insights dashboard   # ~/.local/share/aif-insights/derived/dashboard.html
```

The dashboard is one self-contained HTML file with weekly trends. It holds
private data: keep it on your machine and never commit it.

The rules (link, first-pass CI, docs-only, rework, lead time) are listed at the
top of `aif_insights/github.py`. Known limits:

- Claude Code sessions are linked by its own `pr-link` records, which are
  certain. Codex writes none; a PR URL printed by a successful `gh pr create`
  in the session counts instead. A PR opened another way (the Codex app's own
  button, a browser) is matched by repository and branch name, a weaker link
  marked `branch`. Codex records its git remote, so its repository is exact;
  for Claude Code the working folder's name stands in;
- cost per merged PR counts Claude Code sessions only (Codex cost is empty);
- a squashed or force-pushed PR has lost its first pushed commit, so its
  first-pass CI reads the earliest commit that remains.

A renamed repository needs nothing: GitHub answers for the old name. If a new
repository then takes the old name, its PR numbers start again, so say when the
name changed hands, and rename the cached
`~/.cache/aif-insights/github/owner/name.json` to the new name once:

```toml
[[moved_repos]]
repo = "owner/name"
to = "owner/name-old"
before = 2026-01-31T12:00:00Z    # sessions and PR links before this belong to `to`
```

## Deployments (Dokploy)

`aif-insights deploys` reads deployments from one or more Dokploy panels,
keeps the services built from repositories your sessions touched, and writes
`derived/deploys.parquet` and `derived/deploy_prs.parquet`. `kpis` and the
dashboard then show, per week and environment: successful deployments, merge
to deploy time, change failure rate and recovery time.

Dokploy keeps only the last few deployments of each service, so the history
is copied to `~/.local/state/aif-insights/deploys.json` on every run and only
grows. Once panels are configured, the hourly `collect` job records them too.
Weeks before recording began are estimated from merges (deploy count only).

List the panels in the collector config. It holds no keys:

```toml
[[dokploy]]
name = "prod"
url = "https://panel.example.com"

[[dokploy]]
name = "dev"                       # a panel reachable only over SSH
tunnel = { host = "me@203.0.113.5", identity = "~/.ssh/id_ed25519", local_port = 13000, remote_port = 3000 }
```

Each panel's API key comes from `AIF_DOKPLOY_TOKEN_<NAME>`, else a
`token_file = "path"` in its entry, else the login Keychain. Store it there
once with `aif-insights dokploy-key prod`, run in Terminal: it asks without
showing the key. Where there is no terminal, pipe it in instead, for example
`grep '^DOKPLOY_API_TOKEN=' path/to/.env | cut -d= -f2- | aif-insights dokploy-key prod --stdin`.

```bash
aif-insights github      # first: PRs, with their changed files
aif-insights deploys     # record deployments, then rebuild the tables
aif-insights deploys --no-fetch   # rebuild from the recorded history only
```

The rules are listed at the top of `aif_insights/deploys.py`. Known limits:

- a deployment is matched to PRs by time (the first successful deployment
  after the merge), not by commit;
- services that deploy a prebuilt image, not a GitHub branch, are left out;
- failure and recovery exist only from the day recording began.

## Rubric calibration (phase A3, step 1)

Before an LLM rubric is trusted, people label a sample of sessions and its
answers are compared against theirs (the bar: 90% agreement on outcome, 75% on
the main struggle). Step 1 builds the sample and the labelling page:

```bash
aif-insights calibrate sample --user alice     # 30 sessions, digests, label.html
aif-insights calibrate digest codex <session-id> --user alice   # one digest
aif-insights calibrate check                  # the short blind check: check.html
aif-insights calibrate labels ~/Downloads/check-v0.json         # check and store an export
```

A **digest** is a compact, deterministic timeline of one session: what the
person asked, what the agent said, which files it read and edited, failed
commands, test runs and their results, interruptions, git and PR steps, and how
it ended. It is capped at about 12K tokens; for the calibration set a longer session
keeps its start and end and drops the middle (reviews read it in parts instead,
see below). People and the model judge the same digest, never the raw transcript.

The sample spreads 30 agent sessions over agent and mode with a fixed seed.
Batch calls, empty sessions and sessions missing their main thread are left
out. Rerunning `sample` keeps the drawn set; remove the folder to draw again.

Everything goes to `~/.local/share/aif-insights/calibration/`. It holds private
data: keep it on your machine and never commit it. The exported labels are
hand work: keep a copy.

Step 2 runs the rubric on the same digests and compares:

```bash
pip install 'aif-insights[rubric]'           # the Anthropic SDK
aif-insights calibrate key                   # once: store an API key in the Keychain
aif-insights calibrate run --wait            # one batch: 30 sessions x Haiku, Sonnet, Opus
aif-insights calibrate report                # agreement per model, and the pick
```

Without an API key, `aif-insights calibrate run --via claude-code` sends the same
system prompt, digest and schema through `claude -p` (no tools), which runs on a
Claude subscription. It makes the calls one by one, three at a time, and a
rerun only retries the answers that are missing.

The key can also come from `ANTHROPIC_API_KEY` or an `ant auth login` profile.
The batch costs well under a dollar at batch prices. `run` remembers the batch,
so rerunning it collects the results instead of sending a second one.

The report compares each model with the labels. A person's labels count first.
Reference labels made with more evidence than the digest (the full transcript,
the PR's fate, later sessions) can fill in the rest, but only if they agreed
with the person on the blind-check sessions at the same bar the models must
meet. The bar is 90% agreement on outcome and 75% on the primary struggle; the
cheapest model that clears it is recommended.

The blind check itself is short. `aif-insights calibrate check` draws 10
interactive sessions from the set, the ones the person was in and can recall,
and leaves out any with no message from them. Each session is a card with the
person's messages, the agent's reply to each and the agent's last message,
with the full digest folded away. Each card asks two questions: how the session
ended and what cost the most time. Its export goes through `calibrate labels`
like the full page's. Headless sessions, often started by another agent, are
not in the check: the report shows agreement per mode and says which modes were
compared against reference labels only.

`aif-insights calibrate check --round 2` draws 10 fresh interactive sessions
from the archive, adds them to the set and writes `check-2.html`. Labels from
each round add up. A rubric reworded after round 1 was tuned on those sessions,
so the report scores each round apart, and the later rounds give the fair
score. Model answers are kept per rubric version
(`assessments/rubric=<version>/`); `calibrate report --rubric v0` shows an
older one.

## Session reviews (phase A3, step 3)

```bash
aif-insights review                 # judge every agent session not yet judged, then write reviews.html
aif-insights review --limit 20      # at most 20 sessions, newest first
aif-insights review --page-only     # rebuild reviews.parquet and the page from stored answers
aif-insights calibrate consistency  # after a rubric change: do Sonnet and Opus still agree?

# do the two models agree on the sessions read in parts?
aif-insights review --model claude-opus-5-5 --long-only --limit 10
aif-insights review --consistency
```

Each agent session is turned into its digest and judged by Sonnet 5.5 with the
current rubric, through `claude -p` on a Claude subscription. Everyone's
sessions in the archive are judged; `--user NAME` narrows a run to one person. Batch calls are
left out, and so are sessions with nothing to judge: no tool call, and only
slash commands from the person.

The answer gives the task, the outcome, the struggles that cost real time
(category, root cause and a fix hint), and the reasoning behind each, citing
timeline lines. A session is judged again only when its digest changed (it
went on) or the rubric changed.

A session too long for one digest is read in parts instead of losing its
middle. Each part is about one digest long and repeats the last few lines of
the part before. A call per part writes notes: what happened, and the
struggles with their line numbers, counted across the whole session. A last
call judges the session from its opening, those notes and its closing, with
the same rubric. Sonnet writes the notes and Opus makes that last call. It lists at most 3 struggles, the ones that took the most
time by the clock times in the notes. So a long session costs one call per
part plus one; when only the judgement changes, the stored notes are reused. The page
says how many parts a session was read in, shows the notes, and keeps the whole
timeline, so every `[line]` still links.

Answers are stored one file per session under
`derived/reviews/rubric=<version>/<model>/`, beside the digests they judged.
They are gathered into `derived/reviews.parquet`.

- The dashboard's **Session reviews** section charts the weekly share
  completed, abandoned or failed, and smooth. It lists the most common
  struggles and root causes, and the latest fix hints.
- `reviews.html` lists every session with its reasoning; each `[line]` links to
  the digest.

All of it quotes prompts and agent messages, so it stays on this machine.

This is the model's reading of the transcript, not the person's experience.
The blind check showed the two differ (see the roadmap, A3). The rubric is
guarded by consistency instead: two strong models must keep agreeing as well
as they did when the decision was made.

## Weekly report (phase A3, step 4)

```bash
aif-insights weekly                     # the last complete week, one Opus call
aif-insights weekly --week 2026-W47     # any earlier week
aif-insights weekly --facts-only        # the gathered numbers and findings, no model call
```

The week's numbers are gathered without a model: the session and PR KPIs next
to the mean of the 4 weeks before, the hours the agent waited for a person
(team totals per agent: the report names no one),
and every struggle the reviews listed, with about how many minutes of work it
took. Minutes come from the clock times of the struggle's timeline lines;
gaps of 10 minutes or more are waiting and left out, and a session's
overlapping struggles count each minute once. The costliest sessions come with
their review's reasoning. Raw transcripts are not read.

One Opus call through Claude Code turns the facts into the report: a summary,
what changed and the likely cause, 3 to 5 proposed changes to the factory's
configuration (CLAUDE.md, AGENTS.md, a skill, a hook, a setting), each naming
the KPI it should move and the sessions behind it, and caveats. Session keys
the model cites that are not in the facts are dropped and noted. A run costs
about $0.15 at list price, on the subscription.

Written to `derived/weekly/`: `<week>.html` (linked from the dashboard; its
session links open that session in `reviews.html`), `<week>.md` and
`<week>.json`. The report lists five random sessions of the week for the weekly
spot check: read each one's reasoning against its digest. Private data: it
stays on this machine.

## Shipped changes (phase L3)

When a proposal ships, record it in `~/.config/aif-insights/changes.toml`:

```toml
[[change]]
id = "pre-push-checks"                  # short and unique
title = "Block pushes that fail the known checks"
repo = "owner/name"                     # or "*" for a change to every repository
kpi = "first_pass_ci"                   # a KPI name from the weekly report
shipped = 2026-12-01                    # the day it took effect, no quotes
pr = "owner/name#123"                   # optional
proposal = "2026-W47 #2"                # optional
```

```bash
aif-insights changes                    # each change's KPI before and after
```

Each change's KPI is measured over the 4 weeks before it shipped and over the
time since, with the count behind each number. PR KPIs count the PRs opened in
that repository; session and review KPIs count the sessions linked to a PR in
it (with `"*"`, every session). The verdict is better, worse, about the same
(within 5%), or too early (less than a week, or fewer than 5 PRs or sessions
since). The weekly report shows the same table, and the model is told not to
propose a shipped change again. Nothing is reverted automatically: a person
reads the verdict and decides.

`derived/weekly/findings.json` holds the recurring struggles, decided from the
numbers, not by the model: a struggle and root cause that cost at least 30
minutes this week and appeared in at least 3 sessions over the last 5 weeks.
Its evidence is counts, minutes, session keys and proposal titles; no prompt
or transcript text. The factory files one issue per finding, and recognises it
in later weeks by the struggle and root cause.

To have the daily job file them, name the repository in the config and install
the factory from this repository (`pipx install --force "git+https://github.com/OWNER/AIFactory@main"`,
so `factory` is on the job's PATH):

```toml
[issues]
repo = "OWNER/REPO"    # all findings go here, whatever repository the sessions worked in
```

Use a private repository: the findings carry session ids, time lost and
proposal titles, which can name your other repositories.

After a new report it runs `factory observe --apply` once, and records success
in `derived/weekly/<week>.filed`; a failed filing is logged and retried the next
day. Without `[issues]` nothing is filed. By hand:

```bash
# factory.config.json: {"factory": {"name": "insights",
#   "source": {"provider": "github", "repo": "OWNER/REPO"},
#   "observe": {"provider": "null", "collectors": "software_factory.loop.findings:collectors"},
#   "data": {"provider": "dict"}}}
FACTORY_FINDINGS=~/.local/share/aif-insights/derived/weekly/findings.json \
  factory -c factory.config.json observe --target insights          # plan only
#   ... observe --target insights --apply                            # file the issues
```

## Development

```bash
cd insights
pip install -e ".[dev]"
python -m pytest -q
```
