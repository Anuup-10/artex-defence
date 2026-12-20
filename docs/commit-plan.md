# Commit Plan (14 Weeks, 3-5 Commits per Week)

A suggested GitHub commit sequence for the project. Each row is one commit: an imperative subject line (British English, no emoji), the files it touches and a one-line rationale.

**Status note.** The working directory is not currently a git repository and the files share a single modification date (20 December 2026), so the week numbers below are a planning sequence, not a record of historical commit dates. The table is both a roadmap for continuing work and a grouping to use if the existing tree is committed now. When committing, use the real date of the commit; do not set fabricated `GIT_AUTHOR_DATE` or `GIT_COMMITTER_DATE` values.

**Conventions**

- Subject: `<type>: <summary>` with type one of `feat`, `fix`, `test`, `docs`, `chore`, `refactor`.
- One logical change per commit; stage explicit paths (as listed) rather than `git add -A`.
- `.gitignore` already excludes `__pycache__/`, `.venv/`, `mock_agent/_uploads/`, `mock_agent/access.log`, `mock_agent/c2.log`, `*.local.json`, keys and SSH material. The `evidence/` reports, ground truth, small loopback captures, `evaluation.json`, `run_results.json` and charts are intentionally committed as FYP evidence.
- The plan assumes 3-5 commits per week over 14 weeks (63 commits in total).

## Week 1 - Setup and planning (4 commits)

| # | Commit subject | Files |
|---|---|---|
| 1.1 | `chore: add repository scaffolding and Python ignores` | `.gitignore`, `engine/__init__.py`, `engine/__main__.py` |
| 1.2 | `feat: add Event and Finding data models` | `engine/models.py` |
| 1.3 | `docs: add lab topology and isolation statement` | `docs/lab-topology.md` |
| 1.4 | `docs: add Kali VM setup and host test instructions` | `docs/setup.md` |

## Week 2 - Ingest layer and ATT&CK mapping (5 commits)

| # | Commit subject | Files |
|---|---|---|
| 2.1 | `feat: add Suricata EVE JSON parser` | `engine/ingest.py` |
| 2.2 | `feat: add access log, auth log and JSONL parsers` | `engine/ingest.py` |
| 2.3 | `feat: add Sysmon XML parser` | `engine/ingest.py` |
| 2.4 | `feat: add ATT&CK technique table, rule mapping and severities` | `engine/attck.py` |
| 2.5 | `test: cover ingest parsers and timestamp handling` | `tests/test_engine.py`, `tests/test_ingest_extra.py` |

## Week 3 - Signature layer (4 commits)

| # | Commit subject | Files |
|---|---|---|
| 3.1 | `feat: add AOF_USER_AGENT signature rule` | `engine/signature.py` |
| 3.2 | `feat: add web shell drop and child process signature rules` | `engine/signature.py` |
| 3.3 | `feat: add encoded PowerShell and persistence signature rules` | `engine/signature.py` |
| 3.4 | `test: add positive and negative cases for signature rules` | `tests/test_engine.py` |

## Week 4 - Behavioural layer: velocity and C2 rules (5 commits)

| # | Commit subject | Files |
|---|---|---|
| 4.1 | `feat: add sliding-window helpers and EWMA statistics` | `engine/behaviour.py` |
| 4.2 | `feat: add SCAN_BURST rule with emit throttling` | `engine/behaviour.py` |
| 4.3 | `feat: add C2_OUTBOUND rule for flow and HTTP branches` | `engine/behaviour.py` |
| 4.4 | `feat: add CREDENTIAL_BURST rule for failed logon bursts` | `engine/behaviour.py` |
| 4.5 | `test: add behavioural rule tests with negative cases` | `tests/test_engine.py` |

## Week 5 - Behavioural layer: tool chain and documentation (4 commits)

| # | Commit subject | Files |
|---|---|---|
| 5.1 | `feat: add TOOL_CHAIN stage state machine` | `engine/behaviour.py` |
| 5.2 | `feat: attribute endpoint stages through host_ip_map` | `engine/behaviour.py` |
| 5.3 | `test: cover TOOL_CHAIN with and without inventory mapping` | `tests/test_engine.py` |
| 5.4 | `docs: document detection logic and thresholds` | `docs/methodology.md` |

## Week 6 - Correlation and scoring (4 commits)

| # | Commit subject | Files |
|---|---|---|
| 6.1 | `feat: add union-find incident clustering` | `engine/correlate.py` |
| 6.2 | `feat: add risk scoring, severity bands and incident IDs` | `engine/correlate.py` |
| 6.3 | `feat: add incident titles, summaries and event timeline` | `engine/correlate.py` |
| 6.4 | `test: cover clustering, scoring, IDs and timeline` | `tests/test_correlate.py` |

## Week 7 - Reporting (5 commits)

| # | Commit subject | Files |
|---|---|---|
| 7.1 | `feat: write alerts, incidents and summary JSON` | `engine/report.py` |
| 7.2 | `feat: write timeline and IOC CSV with formula-injection protection` | `engine/report.py` |
| 7.3 | `feat: add self-contained escaped HTML report and limitations` | `engine/report.py` |
| 7.4 | `feat: add SHA-256 evidence manifest` | `engine/report.py` |
| 7.5 | `test: cover CSV safety, HTML escaping and manifest hashes` | `tests/test_report.py` |

## Week 8 - Evaluation harness (4 commits)

| # | Commit subject | Files |
|---|---|---|
| 8.1 | `feat: add rule-level evaluation and layer filters` | `engine/evaluate.py` |
| 8.2 | `feat: add ablation and aggregate metrics` | `engine/evaluate.py` |
| 8.3 | `fix: clamp lab time-to-detect at zero` | `engine/evaluate.py` |
| 8.4 | `test: cover metrics, layer filters and ablation output` | `tests/test_evaluate.py` |

## Week 9 - Sigma export and CLI (5 commits)

| # | Commit subject | Files |
|---|---|---|
| 9.1 | `feat: add Sigma rule export` | `engine/sigma_export.py` |
| 9.2 | `feat: add analyse and sigma CLI subcommands` | `engine/cli.py` |
| 9.3 | `test: cover Sigma export and CLI command` | `tests/test_sigma.py` |
| 9.4 | `chore: export nine Sigma rules to config/sigma` | `config/sigma/aof_user_agent.yml`, `c2_outbound.yml`, `credential_burst.yml`, `encoded_powershell.yml`, `persistence_run_key.yml`, `scan_burst.yml`, `tool_chain.yml`, `webshell_child_process.yml`, `web_shell_drop.yml` |
| 9.5 | `docs: document Sigma export approximations` | `config/sigma/README.md` |

## Week 10 - Mock agent and lab services (5 commits)

| # | Commit subject | Files |
|---|---|---|
| 10.1 | `feat: add inert mock web server` | `mock_agent/lab_server.py` |
| 10.2 | `feat: add standalone C2 listener stub` | `mock_agent/c2_listener.py` |
| 10.3 | `feat: add S1-S4 browsing and scanning scenarios` | `mock_agent/agent.py` |
| 10.4 | `feat: add S5-S6 web shell and full-chain scenarios with emulated endpoint events` | `mock_agent/agent.py` |
| 10.5 | `feat: add S7-S8 negative control scenarios and ground truth output` | `mock_agent/agent.py` |

## Week 11 - Sensor configuration (4 commits)

| # | Commit subject | Files |
|---|---|---|
| 11.1 | `feat: add Suricata lab rules for AOF user agents and web shells` | `config/suricata/lab.rules` |
| 11.2 | `feat: add Suricata C2 callback rule and reference config` | `config/suricata/lab.rules`, `config/suricata/lab.yaml`, `config/suricata/README.md` |
| 11.3 | `feat: add reference Sysmon configuration for optional Windows guest` | `config/sysmon/sysmonconfig.xml`, `config/sysmon/README.md` |
| 11.4 | `docs: add configuration index` | `config/README.md` |

## Week 12 - Scenario runner and lab evidence (5 commits)

| # | Commit subject | Files |
|---|---|---|
| 12.1 | `feat: add scenario runner with tcpdump capture` | `scripts/run_scenarios.py` |
| 12.2 | `feat: add Suricata offline replay and report generation to runner` | `scripts/run_scenarios.py` |
| 12.3 | `chore: record S1-S8 lab run evidence` | `evidence/S1_benign/` ... `evidence/S8_rate_limited/` (`ground_truth.json`, `raw/access.log`, `raw/c2.log`, `raw/capture.pcap`, `raw/eve.json`, `raw/fast.log`, `raw/stats.log`, `raw/suricata.log`, and `raw/endpoint.jsonl` for S5/S6) |
| 12.4 | `chore: add per-scenario reports and manifests` | `evidence/S*/report/` (`alerts.json`, `incidents.json`, `summary.json`, `timeline.csv`, `iocs.csv`, `report.html`, `manifest.json`) |
| 12.5 | `chore: record combined evaluation and runner results` | `evidence/evaluation.json`, `evidence/run_results.json` |

## Week 13 - Charts and analysis write-up (4 commits)

| # | Commit subject | Files |
|---|---|---|
| 13.1 | `feat: add evaluation charts script` | `scripts/make_charts.py` |
| 13.2 | `chore: add evaluation charts to evidence` | `evidence/charts/ablation.png`, `per_scenario_detection.png`, `time_to_detect.png`, `rule_activity.png`, `score_and_severity.png`, `evidence/charts/README.md` |
| 13.3 | `docs: add evaluation results and threats to validity to methodology` | `docs/methodology.md` |
| 13.4 | `docs: add report outline with measured results` | `docs/report-outline.md` |

## Week 14 - Final documentation and submission preparation (5 commits)

| # | Commit subject | Files |
|---|---|---|
| 14.1 | `docs: update README with results and repository layout` | `README.md` |
| 14.2 | `docs: add viva demo script and anticipated questions` | `docs/viva-demo.md` |
| 14.3 | `docs: add code self-review` | `docs/code-review.md` |
| 14.4 | `docs: add 14-week commit plan` | `docs/commit-plan.md` |
| 14.5 | `docs: proofread setup and lab topology guides` | `docs/setup.md`, `docs/lab-topology.md` |

## Suggested git command sequence

The commands below are a template only; they have not been run against this directory. Replace the placeholder name, email and remote URL before use.

```bash
cd /home/kali/artex-fyp          # or D:\FYP\artex_defence on the host

# 1. Initialise the repository on the main branch
git init
git branch -M main
git config user.name "<Your Name>"
git config user.email "<you@example.com>"

# 2. Confirm what will and will not be staged (.gitignore excludes caches, venv, runtime logs, keys)
git status --short

# 3. Stage and commit one logical change at a time, following the table above
git add .gitignore engine/__init__.py engine/__main__.py
git commit -m "chore: add repository scaffolding and Python ignores"

git add engine/models.py
git commit -m "feat: add Event and Finding data models"

git add docs/lab-topology.md
git commit -m "docs: add lab topology and isolation statement"

git add docs/setup.md
git commit -m "docs: add Kali VM setup and host test instructions"

# ...continue with rows 2.1 to 14.5, staging only the files listed for each row

# 4. Verify the history before publishing
git log --oneline
git status

# 5. Publish to GitHub (create the empty remote repository first)
git remote add origin https://github.com/<user>/artex-defence.git
git push -u origin main
```

If the tree is committed in one pass instead of replaying the table, group the commits by subsystem using the same subjects (for example: scaffold and models, ingest and ATT&CK, signature layer, behavioural layer, correlation, reporting, evaluation, Sigma and CLI, mock agent, sensor configuration, runner and evidence, charts, documentation) so the history still reads as a development sequence.

## What not to commit

- `mock_agent/_uploads/`, `mock_agent/access.log`, `mock_agent/c2.log` (runtime artefacts from running the mock services by hand; the runner writes its copies under `evidence/<scenario>/raw/`).
- `__pycache__/`, `*.pyc`, `.venv/`.
- `*.local.json`, `*.pem`, `*.key`, `keys/`, `kali_lab`, `kali_lab.pub`, `known_hosts` (the lab SSH key lives outside the repository).
- Any capture larger than a few MB: move it to a GitHub Release and keep the small loopback pcaps in `evidence/` (see the comment at the end of `.gitignore`).
