# Research Methodology

This document describes the research design, threat model, detection logic, scoring, evaluation method, threats to validity and ethical considerations for the project **Behavioural Detection of Agentic Offensive Frameworks (ARTEX-Class) in a Virtualised Lab**. Every threshold quoted here is the actual default in the code (`engine/behaviour.py` `DEFAULTS`, `engine/attck.py` `SEVERITY`, `engine/correlate.py`).

## 1. Research approach

The project follows a **design science** approach (Hevner et al. style: problem identification -> objectives of a solution -> design and development -> demonstration -> evaluation -> communication):

1. **Problem identification.** Public reporting (FBI FLASH, 13 Nov 2026; CISA alert, 30 Nov 2026, updated 8 Dec 2026; Elastic Security Labs; Unit 42; Microsoft; CrowdStrike; DIVD) shows that agentic offensive frameworks (AOFs) accelerate existing TTPs to machine speed, and that the published detection rule for ARTEX is User-Agent based, which an agent can trivially change.
2. **Objectives.** Design a detection prototype that (a) keeps signature detection for known indicators, (b) adds a behavioural layer that does not depend on the User-Agent, (c) correlates findings into scored, ATT&CK-mapped incidents, and (d) can be evaluated reproducibly in an isolated lab.
3. **Design and development.** The artefact is the `engine/` package (signature, behavioural, correlation, reporting, evaluation, Sigma export), the `mock_agent/` lab simulator, the Suricata rule set and the `scripts/run_scenarios.py` harness.
4. **Demonstration.** Eight scripted scenarios S1-S8 are executed on the Kali VM loopback interface.
5. **Evaluation.** Rule-level precision, recall, F1, scenario counts, ablation across layers and lab time-to-detect are computed from the generated evidence (`engine/evaluate.py`).
6. **Communication.** The README, `docs/`, the FYP report and the viva demo.

## 2. Threat model

### 2.1 Assets and adversary

| Element | Description |
|---|---|
| Adversary | An ARTEX-class agentic offensive framework (or a human driving one) operating from a compromised or attacker-controlled host inside or outside the network, automating recon, exploitation, execution, persistence and C2. |
| Assets | The lab web application (127.0.0.1:8080), the lab endpoint (`kali-lab`), credentials, the detection sensor data and the incident reports. |
| Capabilities assumed | Network scanning at machine speed; HTTP requests with either an AOF User-Agent or a spoofed browser User-Agent; web-shell upload via unrestricted upload; command execution via a web shell; C2 callbacks to non-standard ports; credential spraying against SSH. |
| Out of scope | Encrypted HTTPS payload inspection, kernel-level evasion, supply-chain attacks, real cloud tenants, destructive attacks. |

### 2.2 STRIDE-lite analysis

| STRIDE category | Threat in the lab | Detection / mitigation in the prototype |
|---|---|---|
| **S**poofing | Spoofed User-Agent (S4, S8) hides the agent's identity; valid-account abuse (T1078) | `AOF_USER_AGENT` catches known UAs only; `SCAN_BURST`, `C2_OUTBOUND`, `TOOL_CHAIN`, `CREDENTIAL_BURST` detect behaviour independent of the claimed identity |
| **T**ampering | Web-shell drop and upload tamper with web-accessible content; persistence modifies cron/systemd/Run keys | `WEB_SHELL_DROP`, `WEBSHELL_CHILD_PROCESS`, `PERSISTENCE` |
| **R**epudiation | Automation leaves few human artefacts | Evidence records (`evidence/<scenario>/raw/*`), `manifest.json` with SHA-256 of every generated report file, `iocs.csv` with SHA-256 of each IOC, `timeline.csv` |
| **I**nformation disclosure | C2 exfiltration over non-standard ports; credential spraying | `C2_OUTBOUND` (short low-volume flows, shell-like UAs), `CREDENTIAL_BURST` |
| **D**enial of service | High-velocity scanning/probing saturates services | `SCAN_BURST` raises an early alert; the lab is loopback-only so no third party is affected |
| **E**levation of privilege | Exploit -> command execution -> web shell -> persistence | `TOOL_CHAIN` links RECON -> EXPLOIT -> EXEC -> C2 per actor; correlation raises the incident score to CRITICAL |

### 2.3 ATT&CK mapping of ARTEX-class TTPs to the nine rules

Mapping is defined in `engine/attck.py` (`TECHNIQUES`, `RULE_TECHNIQUES`, `SIGNATURE_RULES`, `BEHAVIOURAL_RULES`, `SEVERITY`) and is the single source of truth used by the reports, the evaluator and the Sigma export.

| Rule | Layer | Severity | ATT&CK techniques |
|---|---|---|---|
| `AOF_USER_AGENT` | Signature | 40 | T1595.002 Active Scanning: Vulnerability Scanning |
| `WEB_SHELL_DROP` | Signature | 80 | T1505.003 Server Software Component: Web Shell; T1105 Ingress Tool Transfer; T1140 Deobfuscate/Decode Files or Information |
| `WEBSHELL_CHILD_PROCESS` | Signature | 70 | T1505.003; T1059.001 PowerShell; T1059.003 Windows Command Shell; T1059.004 Unix Shell |
| `ENCODED_POWERSHELL` | Signature | 60 | T1059.001; T1140 |
| `PERSISTENCE` | Signature | 60 | T1547.001 Registry Run Keys; T1543.003 Windows Service; T1053.005 Scheduled Task; T1053.003 Cron |
| `SCAN_BURST` | Behavioural | 30 | T1046 Network Service Discovery; T1595.002 |
| `C2_OUTBOUND` | Behavioural | 75 | T1071.001 Web Protocols; T1571 Non-Standard Port; T1105 |
| `TOOL_CHAIN` | Behavioural | 90 | T1595.002; T1190 Exploit Public-Facing Application; T1078 Valid Accounts; T1071.001 |
| `CREDENTIAL_BURST` | Behavioural | 65 | T1110.003 Brute Force: Password Spraying; T1078.004 Valid Accounts: Cloud Accounts |

The threat context also references T1190, T1505.003 and T1078.004 as the headline ARTEX techniques reported by Unit 42, the DIVD incident and Microsoft Storm-0940 respectively.

## 3. Detection design

### 3.1 Signature layer (`engine/signature.py`)

Operates on normalised `Event` records (HTTP/access requests and endpoint process, registry and file-create events). Regexes are matched case-insensitively.

- **`AOF_USER_AGENT`** - lower-cased User-Agent matched against `AOF_UA_PATTERNS`: `(^|\s)artex-[a-z0-9_.*/-]+`, `\bnorma/0\.4\b`, `\bantifox-[a-z0-9_.-]+`, `\bscopeweaver\b`, `\bcyberstrikeai-[a-z0-9_.-]+`, `\bhexstrike-[a-z0-9_.-]+`. One finding per request, key `ua|<family>|<src_ip>`.
- **`WEB_SHELL_DROP`** - any of: HTTP/access `POST` whose URL contains a script extension (`.php`, `.phtml`, `.jsp`, `.jspx`, `.aspx`, `.ashx`, `.asmx`, `.cer`, `.asa`, `.cgi`, `.pl`) and an upload hint (`upload|file|write|save|import`); Suricata `fileinfo` whose filename has a script extension; a process command line with `certutil ... -decode`; `base64 -d`/`--decode` with `/var/www`, `wwwroot`, `uploads`, `.php`, `.jsp` or `.aspx`; `echo`/`printf ... | base64 -d >` a script file; `echo`/`printf ... |` into `/var/www`, `/usr/share/nginx`, `/srv/www`, `wwwroot`, `/var/www/html/uploads`; a `filecreate` under `/var/www/...` or `wwwroot...` with a script extension.
- **`WEBSHELL_CHILD_PROCESS`** - process event whose parent matches a web-server process (`apache2?`, `httpd`, `nginx`, `w3wp.exe`, `php-cgi`, `php-fpm`, `tomcat`, `java.exe`, `iisexpress`) and whose image or command line matches a shell/tool (`cmd.exe`, `powershell`, `pwsh`, `/bin/sh`, `/bin/bash`, `sh`, `certutil`, `curl`, `wget`, `bitsadmin`, `mshta`).
- **`ENCODED_POWERSHELL`** - `powershell[.exe]` followed by `-e`, `-enc`, `-encodedcommand` (any prefix of the long form), or `powershell` image with `FromBase64String(`.
- **`PERSISTENCE`** - command lines with `sc create`, `New-Service`, `reg add ...\services\`, Run-key registry paths (`\currentversion\run(once)\`), `reg ... \run ... add`, crontab/cron.d edits (`/etc/cron`, `/var/spool/cron`, `crontab -`), systemd (`/etc/systemd/system/`, `systemctl enable`, `.service` with `ExecStart`/`WantedBy`) when a suspicious path is present (`/tmp/`, `/dev/shm/`, `/var/tmp/`, `/home/<user>/`, `\users\public\`, `\appdata\`, `\temp\`, `\programdata\`, `\windows\temp\`); registry events (Sysmon 13) writing a Run key; `filecreate` under `/etc/systemd/system/`, `/etc/cron*` or `/var/spool/cron`.

### 3.2 Behavioural layer (`engine/behaviour.py`)

Default tunables (`DEFAULTS`, all overridable through the `--config` JSON of `engine analyse`):

| Key | Default | Meaning |
|---|---|---|
| `window_s` | 60.0 | Sliding window for flow/HTTP velocity (seconds) |
| `scan_min_flows` | 25 | Flows per source in the window (used together with >= 10 unique ports) |
| `scan_min_ports` | 15 | Unique destination ports per source in the window |
| `scan_min_hosts` | 8 | Unique destination IPs per source in the window |
| `scan_min_syn_only` | 20 | SYN-only flows (no SYN-ACK/ACK) per source in the window |
| `scan_z` | 3.0 | EWMA z-score threshold for the per-second flow rate |
| `ewma_alpha` | 0.2 | EWMA smoothing factor |
| `c2_min_flows` | 2 | Minimum short flows to the same (src, dst, port) before `C2_OUTBOUND` fires |
| `c2_max_bytes` | 20000 | Maximum bytes_tx + bytes_rx for a flow to count as "short" |
| `cred_fail_threshold` | 10 | Failed logons from one source IP within the window |
| `cred_window_s` | 60.0 | Credential-burst sliding window (seconds) |
| `chain_window_s` | 300.0 | Sliding window of the RECON -> EXPLOIT -> EXEC -> C2 sequence (seconds) |
| `http_error_ratio` | 0.3 | HTTP error ratio (status in 400, 401, 403, 404, 500, 502, 503) required for the EXPLOIT stage |
| `host_ip_map` | `{"kali-lab": "127.0.0.1"}` | Asset inventory: endpoint hostname -> network actor IP |

Constant `NON_STANDARD_C2_PORTS = {4444, 4445, 1337, 31337, 8081, 8443, 9001, 6667, 5555, 12345, 54321}`. Constant `SHELL_UA` substrings: `curl/`, `wget/`, `python-requests`, `python-urllib`, `go-http-client`, `powershell`, `netcat`, `ncat`, `mozilla/5.0 (compatible; msie`, `libwww-perl`.

#### 3.2.1 `SCAN_BURST` - sliding window with EWMA velocity z-score

Events considered: `kind == "flow"` with a non-empty `src_ip`. Per source IP, deques of flow timestamps (and destination IP), port timestamps, host timestamps and SYN-only timestamps are pruned to the last `window_s` seconds. Metrics:

- `flows` = number of flows in the window;
- `ports` = number of distinct destination ports in the window;
- `hosts` = number of distinct destination IPs in the window;
- `syn` = number of SYN-only flows;
- `rate` = `flows / span`, where `span = max(1.0, min(window_s, now - oldest_flow_ts + 1.0))`.

EWMA tracker (`_Ewma`): the first sample initialises `mean = x`, `var = max(x, 1.0)` and returns z = 0. For each later sample:

```
std  = sqrt(max(var, 1e-6))
z    = (x - mean) / std          # z-score before update
diff = x - mean
mean = mean + alpha * diff
var  = (1 - alpha) * (var + alpha * diff * diff)
```

To avoid alert storms, the tracker is updated and evaluated at most once per `window_s` per source (`last_scan_emit`, checked as `e.ts - last_scan_emit < window`), so a sustained scan yields one `SCAN_BURST` finding per source per window. Reasons collected (any one fires the rule):

| Criterion | Condition |
|---|---|
| Flow count (guarded) | `flows >= 25` **and** `ports >= 10` (a burst of many flows to one port, such as HTTP keep-alive browsing, is not a scan) |
| Unique ports | `ports >= 15` |
| Unique hosts | `hosts >= 8` |
| SYN-only | `syn >= 20` |
| Rate anomaly | `z >= 3.0` **and** `flows >= 10` **and** `ports >= 5` |

Evidence is up to 40 flows from the same source in the window; `related` is the sorted set of destination IPs. Key `scan|<src_ip>`.

#### 3.2.2 `C2_OUTBOUND` - short repeated flows to non-standard ports

Two branches, both keyed by `(src_ip, dest_ip, dest_port)` and emitting at most one finding per key (`c2_seen`):

1. **Flow branch** - a `flow` event with `dest_port` in `NON_STANDARD_C2_PORTS` and `bytes_rx + bytes_tx < 20000` is appended to `c2_flows[key]`; the finding fires when the count for that key reaches `c2_min_flows` (2). A single short flow is treated as a scan probe, not a beacon.
2. **HTTP branch** - an `http` event with method `GET`/`POST`, `dest_port` in `NON_STANDARD_C2_PORTS` and a User-Agent containing one of the `SHELL_UA` substrings; fires on the first such request per key.

#### 3.2.3 `CREDENTIAL_BURST` - failed logon velocity

Events considered: `kind == "logon"` with `success == False` and a non-empty `src_ip` (populated by `events_from_auth_log` from sshd `Failed password`/`publickey`/`none` lines). Per source IP, failed logons are kept in a deque pruned to `cred_window_s` (60 s). When the deque reaches `cred_fail_threshold` (10) the rule fires once per source IP (`cred_emitted`), reporting the number of failures and distinct usernames in the window. The rule re-arms only after the source has been silent (no failed logon) for a full `cred_window_s`, so a second spraying campaign from the same IP later in the log is reported again while a continuous campaign produces one finding. Key `cred|<src_ip>`.

Note: the current scenario runner does not generate an `auth.log`, so `CREDENTIAL_BURST` is covered by unit tests (`test_credential_burst`, `test_credential_burst_negative`) and by the parser, not by the S1-S8 corpus.

#### 3.2.4 `TOOL_CHAIN` - per-actor stage state machine

Stages: **RECON -> EXPLOIT -> EXEC -> C2**, per actor (source IP for network stages; endpoint hostname resolved through `host_ip_map`, otherwise the hostname is its own actor).

| Stage | Network-side trigger | Endpoint-side trigger |
|---|---|---|
| RECON | >= 20 flows from the source across >= 10 distinct ports within `window_s` (60 s) | - |
| EXPLOIT | >= 10 HTTP requests from the source within 60 s, error ratio (status in 400, 401, 403, 404, 500, 502, 503) >= `http_error_ratio` (0.3), and the current response is 200, 201, 204, 301 or 302 | - |
| EXEC | successful `logon` from the source (auth log `Accepted ...`) | `process` event whose command line contains `certutil`, `powershell`, `cmd.exe`, `curl`, `wget`, `netcat`, `ncat` or `nc ` |
| C2 | - | `netconnect` event whose `dest_port` is in `NON_STANDARD_C2_PORTS`, or whose image contains `curl`, `powershell`, `cmd.exe`, `nc`, `ncat` or `python` |

A `TOOL_CHAIN` finding fires for an actor at the first stage event where at least **3 distinct stages** are present, or **RECON + EXPLOIT + EXEC** are all present, inside a sliding `chain_window_s` (300 s) ending at that event: the actor's combined stage events are walked in time order and only stages within `[t - chain_window_s, t]` are counted, so an old RECON stage cannot suppress a later, tight chain. The finding timestamp is that triggering stage event, the summary lists the stage order within the window, and up to 60 stage events are attached as evidence. Key `chain|<actor>`.

### 3.3 Correlation and risk scoring (`engine/correlate.py`)

- **Union-find clustering.** Each finding contributes indicators `actor:<actor>` and `rel:<actor>` (and `rel:<r>` for every related indicator). Two findings are unioned when they share an indicator and their timestamps differ by at most `DEFAULT_WINDOW_S = 300.0` s. This is how endpoint findings (whose `related` contains the IP from `host_ip_map`) merge with network findings for the same IP, and how an actor's findings and the findings of the hosts it touched merge.
- **Risk score.** For each cluster, `score = min(100, sum(SEVERITY[rule] for distinct rules in the cluster))`. Distinct rules only, so repeated findings of the same rule do not inflate the score.
- **Severity bands.** `CRITICAL >= 85`, `HIGH >= 60`, `MEDIUM >= 35`, otherwise `LOW`.
- **Incident ID.** `INC-<start UTC as YYYYMMDDTHHMMSSZ>-<sha256(first actor)[:6]>`.
- **Worked examples from the recorded run** (`evidence/S*/report/incidents.json`): S2 has one incident with only `SCAN_BURST` (30) = 30, band LOW; S3 has `AOF_USER_AGENT` (40) + `SCAN_BURST` (30) = 70, band HIGH; S4 has only `SCAN_BURST` (30) = 30, band LOW; S5 has `WEB_SHELL_DROP` (80) + `WEBSHELL_CHILD_PROCESS` (70) + `PERSISTENCE` (60) = 210, capped at 100, band CRITICAL; S6 has all seven rules (`AOF_USER_AGENT`, `C2_OUTBOUND` 75, `PERSISTENCE`, `SCAN_BURST`, `TOOL_CHAIN` 90, `WEBSHELL_CHILD_PROCESS`, `WEB_SHELL_DROP`), well above 100, capped at 100, band CRITICAL. S1, S7 and S8 produce no alerts and therefore no incidents.
- **Timeline.** Events in `[start - 60 s, end + 60 s]` whose `src_ip`, `dest_ip` or `hostname` is in the cluster's actors or related indicators, sorted by time and capped at 500 rows. The HTML report renders every row of the (500-row capped) timeline, and `iocs.csv` records `first_seen_utc` as the earliest timestamp across all evidence for that IOC (not the first one encountered).
- **Title.** Rule-driven summary, e.g. `Agentic intrusion chain from <actor>: scan, exploit, web shell and outbound C2` when `TOOL_CHAIN` co-occurs with `WEB_SHELL_DROP`/`WEBSHELL_CHILD_PROCESS`.
- **Deduplication.** Before correlation, `engine/cli.py` keeps one finding per `(rule, key)` (first by `(ts, rule, actor)`), so the same User-Agent seen in both Suricata and the access log produces a single finding.
- **Reports.** `engine/report.py` writes `alerts.json`, `incidents.json`, `summary.json`, `timeline.csv`, `iocs.csv` (with SHA-256 per IOC, CSV formula injection protection), a self-contained escaped `report.html` and `manifest.json` (SHA-256 and byte size of each artefact). `LIMITATIONS` is embedded in `summary.json`, `manifest.json` and `report.html`.

## 4. Evaluation methodology (`engine/evaluate.py`)

### 4.1 Ground truth and corpus

Each scenario writes `evidence/<scenario>/ground_truth.json` with `scenario`, `first_malicious_ts`, `expected_rules`, `forbidden_rules`, `notes`, `events` and `endpoint_telemetry` (`"emulated"`). The corpus is 8 scenarios:

- **Positive scenarios:** S2 (plain scan), S3 (ARTEX UA scan), S4 (UA-spoofed scan), S5 (web shell drop), S6 (full chain).
- **Benign baseline:** S1 (normal browsing), expected rules empty; any detected rule is a false positive.
- **Negative controls:** S7 (low-and-slow scan) and S8 (rate-limited spoofed-UA requests), expected rules empty with explicit forbidden rules (`SCAN_BURST`, `TOOL_CHAIN` for S7; `SCAN_BURST`, `TOOL_CHAIN`, `AOF_USER_AGENT` for S8). They test the acknowledged boundary: the agent should not fire on them.

### 4.2 Metrics

Evaluation is at the **scenario-rule** level. For a scenario with expected set E and detected set D (distinct rules present in `report/alerts.json`):

- `tp_rules = E ∩ D`, `fn_rules = E − D`, `fp_rules = D − E`, `forbidden_hit = D ∩ F` where F is the forbidden set.
- Per-rule `time_to_detect_s = round(max(0.0, min(alert ts for rule) − first_malicious_ts), 3)` for each true-positive rule; the result is clamped at 0, so an alert whose timestamp precedes `first_malicious_ts` (for example an event captured slightly before the ground-truth marker) is reported as 0.0 rather than a negative value.

Aggregated over scenarios: `tp = Σ|tp_rules|`, `fn = Σ|fn_rules|`, `fp = Σ|fp_rules|`, `precision = tp / (tp + fp)`, `recall = tp / (tp + fn)`, `F1 = 2PR/(P+R)`, `scenarios_fully_detected` = scenarios with no FN and no FP, `forbidden_hits = Σ|forbidden_hit|`.

### 4.3 Ablation

`engine/evaluate.py` re-evaluates the **same** `report/alerts.json` files under three layer filters:

| Configuration | Rule set | Handling of expected rules from the excluded layer |
|---|---|---|
| `signature_only` | `SIGNATURE_RULES` (5 rules) | reported as `out_of_scope_rules`, removed from `expected` |
| `behavioural_only` | `BEHAVIOURAL_RULES` (4 rules) | reported as `out_of_scope_rules`, removed from `expected` |
| `combined` | all 9 rules | - |

A rule from the *active* layer that fires in a negative scenario is still a false positive. Because an expected rule from the excluded layer is removed from `expected` rather than counted as a false negative, all three configurations report `fn_rules` 0, `fp_rules` 0 and precision, recall and F1 of 1.0 on this corpus; the distinguishing figure is `tp_rules`. In `evidence/evaluation.json` (recorded run): `signature_only` `tp_rules` 8, `behavioural_only` `tp_rules` 6, `combined` `tp_rules` 14. The 8 signature-layer expected rules come from S3 (`AOF_USER_AGENT`), S5 (`PERSISTENCE`, `WEBSHELL_CHILD_PROCESS`, `WEB_SHELL_DROP`) and S6 (`AOF_USER_AGENT`, `PERSISTENCE`, `WEBSHELL_CHILD_PROCESS`, `WEB_SHELL_DROP`); the 6 behavioural-layer expected rules come from S2 (`SCAN_BURST`), S3 (`SCAN_BURST`), S4 (`SCAN_BURST`) and S6 (`C2_OUTBOUND`, `SCAN_BURST`, `TOOL_CHAIN`). Neither single layer covers all 14 expected rules; only the combined configuration detects all 14 across S2-S6. The ablation shows what each layer contributes on this corpus, given the same evidence, without re-running the engine.

### 4.4 Evidence and reproducibility

`scripts/run_scenarios.py` runs each scenario end to end: start mock web server and C2 listener, start `sudo -n tcpdump -i lo`, run the mock agent, stop capture, replay the pcap through Suricata offline (`-r ... -k none`) with `config/suricata/lab.rules`, load events, analyse, write reports and evaluate. Suricata's `alert` records (the `lab.rules` signatures) are ingested as `kind="alert"` events for completeness, but no engine rule consumes them: the evaluation measures the Python engine (`engine/signature.py` + `engine/behaviour.py`) alone, so the Suricata rules are a parallel, reference signature set and do not contribute to any TP/FP count. The loopback-only capture, the deterministic mock agent, the ground-truth JSON and the `manifest.json` hashes make the run reproducible; `evidence/` is committed so the numbers in `evidence/evaluation.json` can be traced to the raw logs and reports.

## 5. Threats to validity

- **Construct validity.** Endpoint telemetry in S5/S6 is emulated JSON lines in Sysmon shape written by the mock agent, not Sysmon XML from a Windows host; the mock agent replays documented TTPs and is not the real ARTEX tool. The metric is rule-level presence per scenario, not per-event precision/recall, so it does not capture alert volume or event-level false-positive rates. Scenario ground truth is authored together with the scenarios.
- **Internal validity.** Thresholds were chosen by design against the same scripted scenarios used for evaluation, so the measured recall is an upper bound for this corpus (overfitting risk). Suricata runs offline on a captured pcap rather than live; this is deterministic but differs from live sensor behaviour (flow timeouts, packet loss). Capture start/stop timing (0.4 s before and 0.8 s after the scenario) could clip edge flows.
- **External validity.** One Kali VM, loopback-only traffic, one host, eight scripted scenarios and nine rules. The results do not establish performance on a production network, on real ARTEX or fork traffic, on HTTPS payloads, or against an adversary who deliberately evades the thresholds (beyond S7/S8). The `AOF_USER_AGENT` list ages quickly as new AOFs appear.
- **Conclusion validity.** The corpus is small (8 scenarios, 9 rules), so precision/recall/F1 have coarse granularity; the ablation reuses the same alerts, so it measures layer contribution on this corpus only. `CREDENTIAL_BURST` and the `auth.log`/Sysmon-XML parsers are exercised by unit tests, not by the S1-S8 corpus.

## 6. Ethical considerations

- All traffic is confined to the Kali VM's loopback interface on a private VMware NAT network (192.168.80.0/24); no external host, service or credential is contacted.
- No real offensive tooling or live malware is used; the mock agent is a deterministic Python simulator, the "vulnerable" web server is inert (command injection only echoes; uploads are stored and never executed), and the C2 listener only logs and replies `OK`.
- The lab SSH key is kept outside the repository and excluded from version control.
- The project is defensive; it does not distribute an attack capability.
- The claim boundary is stated in the README and every generated report: controlled virtual lab, small synthetic known-answer corpus, not a commercial EDR benchmark; lab time-to-detect is not live endpoint latency.
