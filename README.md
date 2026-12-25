# Behavioural Detection of Agentic Offensive Frameworks (ARTEX-Class) in a Virtualised Lab

A Final Year Project (FYP) prototype that detects ARTEX-class, LLM-driven offensive activity by **behaviour and velocity**, not only by User-Agent strings. It pairs a stdlib-only Python detection engine with an isolated Kali Linux lab, an offline Suricata sensor and a deterministic mock agent that replays documented ARTEX tactics, techniques and procedures (TTPs). The engine has two detection layers: a **signature layer** (known agentic-offensive-framework User-Agents, web-shell drops, encoded PowerShell, persistence) and a **behavioural layer** (EWMA/z-score scan bursts, short-flow C2 beacons, a RECON -> EXPLOIT -> EXEC -> C2 tool-chain state machine and credential spraying). Findings are correlated into scored incidents mapped to MITRE ATT&CK and exported as JSON, CSV, a self-contained HTML report and Sigma rules.

The project's central experiment is the **UA-spoofing evasion test** (scenario S4): the same scan and probing behaviour as S3, but with an ordinary browser User-Agent. Signature-only detection misses it; the behavioural layer catches it. Scenario S6 exercises the full chain (scan, exploit, web shell, C2 callback) end to end.

## ARTEX threat context

- **What ARTEX is.** ARTEX is an LLM-driven "agentic offensive framework" (AOF) written in Go, organised as a planner -> worker multi-agent system that drives ordinary tools (nmap, Evil-WinRM, CrackMapExec, curl, netcat) to run intrusions at machine speed. It was open-sourced in July 2026 and its repository was deleted on 8 October 2026, but thousands of forks and copies (for example ScopeWeaver, AntiFox, HexStrike, CyberStrikeAI) continue to circulate.
- **TTPs.** AOFs do not invent new techniques; they automate and accelerate existing ones: active scanning and vulnerability discovery (T1595.002, T1046), exploitation of public-facing applications (T1190), web-shell drops (T1505.003) such as `echo ... | certutil -decode`, valid-account abuse and credential spraying (T1078.004, T1110.003), execution via shell and PowerShell (T1059), persistence (T1547.001, T1543.003, T1053) and command-and-control over web protocols or non-standard ports (T1071.001, T1571, T1105).
- **Public reporting.** FBI FLASH (13 November 2026) warned that intrusion stages were automated at machine speed, in some cases reaching privileged access in under three hours. CISA's alert of 30 November 2026 (updated 8 December 2026) advises centralised, tamper-protected logging, detection of high-volume bursts and outbound anomalies, and AOF-specific incident-response playbooks. Reported incidents include the DIVD breach via the Zammad CVE-2026-102489 / CVE-2026-102490 (root in about 19 minutes, rogue API key `artex-i13033`, systemd/cron persistence), Unit 42's observation of web shells dropped with `echo ... | certutil -decode`, Microsoft's tracking of Storm-3358 and Storm-0940, and CrowdStrike's Vapor Panda activity.
- **The detection gap.** The public Elastic Security Labs rule "Potential Agentic Offensive Frameworks User Agent" matches a fixed list of User-Agents (`artex-agent`, `artex-judge-*`, `artex-enrich/*`, `norma/0.4`, `antifox-enrich/1.0`, `scopeweaver`, `CyberStrikeAI-WebShell/1.0`, `HexStrike-HTTP-Framework/1.0`, `HexStrike-BrowserAgent/1.0`). Elastic itself notes that agents self-report in only a fraction of their traffic and otherwise use ordinary `curl`, `python-requests` or browser User-Agents. A one-line change to the User-Agent defeats signature-only detection, so a behavioural layer that watches *what the traffic does* is required.

## Companion repository

This project has a companion repository, [`Anuup-10/artex-target`](https://github.com/Anuup-10/artex-target), the self-defending lab website. It is a deliberately vulnerable web application with a honeypot / deception layer that the ARTEX attacker is also run against in the Kali VM lab. The two repositories split the work of the FYP:

| Repository | Role |
|---|---|
| [`Anuup-10/artex-defence`](https://github.com/Anuup-10/artex-defence) (this repository) | The behavioural detection engine: signature and behavioural layers, ATT&CK mapping, incident correlation, reporting and Sigma export. It is evaluated with the deterministic mock agent on the S1-S8 scenarios. |
| [`Anuup-10/artex-target`](https://github.com/Anuup-10/artex-target) | The self-defending lab website: detection, honeypot / deception layer, alerting and blocking on the target web application that ARTEX attacks. |

## Architecture

```mermaid
flowchart LR
    subgraph Lab["Isolated Kali VM (loopback only)"]
        MA["mock_agent/agent.py<br/>S1-S8 scenario replay"]
        WS["mock_agent/lab_server.py<br/>127.0.0.1:8080"]
        C2["mock_agent/c2_listener.py<br/>TCP stub on port 4444"]
        TD["tcpdump -i lo"]
    end

    TD -->|capture.pcap| SUR["Suricata offline replay<br/>lab.rules -> eve.json"]
    WS -->|access.log| ING
    C2 -->|c2.log| EV
    MA -->|endpoint.jsonl<br/>emulated Sysmon shape| ING

    subgraph Engine["engine/ (Python stdlib only)"]
        ING["ingest.py<br/>normalise -> Event"]
        SIG["signature.py<br/>AOF_USER_AGENT, WEB_SHELL_DROP,<br/>WEBSHELL_CHILD_PROCESS,<br/>ENCODED_POWERSHELL, PERSISTENCE"]
        BEH["behaviour.py<br/>SCAN_BURST, C2_OUTBOUND,<br/>TOOL_CHAIN, CREDENTIAL_BURST"]
        COR["correlate.py<br/>union-find incidents,<br/>risk score, ATT&CK"]
        REP["report.py<br/>alerts.json, incidents.json,<br/>report.html, timeline.csv,<br/>iocs.csv, manifest.json"]
        ING --> SIG
        ING --> BEH
        SIG --> COR
        BEH --> COR
        COR --> REP
    end

    SUR -->|eve.json| ING
    REP --> EVAL["evaluate.py<br/>TP/FN/FP, ablation,<br/>time-to-detect"]
    REP --> CH["scripts/make_charts.py<br/>evidence/charts/*.png"]
    SIG -.->|export| SIGMA["engine/sigma_export.py<br/>config/sigma/*.yml"]
```

ASCII view of the same data flow:

```
 telemetry sources                 engine/                                   outputs
 -----------------                 -------                                   -------
 capture.pcap --Suricata--> eve.json --+
 access.log (web server)  ------------+--> ingest.py --> Event stream
 endpoint.jsonl (emulated Sysmon) ----+                  |
                                                          +--> signature.py --+
                                                          |    (5 rules)      |
                                                          +--> behaviour.py --+--> correlate.py --> report.py
                                                               (4 rules)             incidents       alerts.json
                                                                                     risk score      incidents.json
                                                                                     ATT&CK          report.html
                                                                                                     timeline.csv
                                                                                                     iocs.csv
                                                                                                     manifest.json
                                                                                          |
                                                                                          +--> evaluate.py --> evaluation.json
                                                                                          +--> sigma_export.py --> config/sigma/*.yml
```

## Repository layout

```
artex_defence/
|-- README.md
|-- .gitignore
|-- LICENSE                      # MIT licence
|-- .gitattributes               # text=auto eol=lf; PNG/pcap/JPG/GIF marked binary
|-- requirements-charts.txt      # optional numpy + matplotlib for scripts/make_charts.py only
|-- .github/workflows/tests.yml  # CI: unit tests on ubuntu-latest and windows-latest (Python 3.11, 3.12, 3.13)
|-- engine/                      # Python 3.11+ stdlib-only detection engine
|   |-- models.py                # Event and Finding dataclasses
|   |-- ingest.py                # Suricata EVE, Sysmon XML, access.log, auth.log, JSONL parsers
|   |-- attck.py                 # ATT&CK technique table, rule->technique map, severities
|   |-- signature.py             # 5 signature rules
|   |-- behaviour.py             # 4 behavioural rules + DEFAULTS thresholds
|   |-- correlate.py             # union-find incident clustering, risk scoring, timeline
|   |-- report.py                # JSON/CSV/HTML writers, LIMITATIONS
|   |-- evaluate.py              # rule-level metrics, ablation, time-to-detect
|   |-- sigma_export.py          # Sigma YAML rule export
|   |-- cli.py                   # python -m engine analyse|sigma
|   `-- __main__.py
|-- mock_agent/                  # lab-only attacker simulator and mock services
|   |-- agent.py                 # S1-S8 scenarios, ground_truth.json, emulated endpoint events
|   |-- lab_server.py            # deliberately vulnerable web app (127.0.0.1:8080)
|   `-- c2_listener.py           # standalone TCP listener stub (binds 127.0.0.1:4444 by default; --host overrides)
|-- scripts/
|   |-- run_scenarios.py         # capture -> Suricata replay -> analyse -> evaluate (Linux/Kali and native Windows 11)
|   `-- make_charts.py           # matplotlib charts from evidence/evaluation.json and per-scenario reports
|-- config/
|   |-- README.md                # index of the detection-content and sensor configuration
|   |-- suricata/lab.rules       # 12 network signature rules (SIDs 2026001-2026008, 2026010-2026012, 2026020)
|   |-- suricata/lab.yaml        # minimal reference Suricata configuration (not used by the runner)
|   |-- sigma/                   # 9 exported Sigma rules + README (python -m engine sigma -o config/sigma)
|   `-- sysmon/sysmonconfig.xml  # reference Sysmon 15+ configuration for the optional Windows guest (not used by the runner)
|-- tests/                       # stdlib unittest suite (125 tests in 7 modules)
|   |-- test_engine.py           # ingest parsers, signature and behavioural rules, tool chain
|   |-- test_ingest_extra.py     # additional ingest cases (timestamps, JSONL, access/auth logs, Sysmon variants)
|   |-- test_correlate.py        # clustering, scoring, incident IDs, titles, timeline
|   |-- test_evaluate.py         # TP/FN/FP, layer filters, precision/recall/F1, ablation output
|   |-- test_report.py           # CSV safety, manifest hashes, HTML escaping, limitations
|   |-- test_sigma.py            # Sigma export contents and CLI command
|   `-- test_code_review_fixes.py  # regression tests for the code-review fixes (CR-01..CR-08, CR-14..CR-31 where fixed)
|-- evidence/                    # generated by the runner; committed as FYP test evidence
|   |-- evaluation.json          # combined + ablation metrics
|   |-- run_results.json         # per-scenario runner output
|   |-- charts/                  # ablation.png, per_scenario_detection.png, time_to_detect.png, rule_activity.png, score_and_severity.png
|   `-- <scenario>/              # raw/ captures, ground_truth.json, report/
`-- docs/
    |-- lab-topology.md
    |-- setup.md
    `-- methodology.md
```

## Clone and run

The repository is hosted as a public GitHub repository at `https://github.com/Anuup-10/artex-defence`. Cloning needs no authentication:

```bash
git clone https://github.com/Anuup-10/artex-defence.git
cd artex-defence
```

All commands below run **from the repository root**. The Python detection engine, the mock agent and the unit tests are pure standard library, so they run identically on Linux and Windows with plain Python 3.11+ (CI runs them on `ubuntu-latest` and `windows-latest`). Only the live lab runner needs Suricata plus a capture tool (`tcpdump` on Linux, Wireshark's `dumpcap.exe` on Windows), and only `scripts/make_charts.py` needs numpy and matplotlib.

### Unit tests and offline engine (Linux and Windows)

| Step | Linux | Windows (PowerShell) |
|---|---|---|
| Unit tests (no root, no network, no Suricata) | `python3 -m unittest discover -s tests -v` | `py -3 -m unittest discover -s tests -v` |
| Engine on one evidence folder | `python3 -m engine analyse -i evidence/S6_full_chain/raw -o evidence/S6_full_chain/report --scenario S6_full_chain` | `py -3 -m engine analyse -i evidence\S6_full_chain\raw -o evidence\S6_full_chain\report --scenario S6_full_chain` |
| Combined and ablation evaluation | `python3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json` | `py -3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json` |
| Export Sigma rules | `python3 -m engine sigma -o config/sigma` | `py -3 -m engine sigma -o config/sigma` |

`python` works as well as `py -3` on Windows if it points to Python 3.11 or newer. The engine accepts `--layers both|signature|behavioural`, `--config <cfg.json>` (to override behavioural thresholds such as `window_s`, `scan_min_ports` or `host_ip_map`) and `--scenario <name>` (embedded in report metadata).

### Live lab runner

The live runner captures loopback traffic, replays the pcap through Suricata offline, analyses the result and evaluates each scenario. Run the preflight check first; it prints the platform, Python version, capture tool, capture interface, Suricata and its config, sudo status (Linux) and numpy/matplotlib availability, and exits 0 only if the lab is ready.

Linux / Kali (packages and sudoers are covered in [docs/setup.md](docs/setup.md)):

```bash
python3 -m scripts.run_scenarios --check
python3 -m scripts.run_scenarios --evidence evidence
python3 -m scripts.run_scenarios --scenarios S3_artex_ua_scan,S4_spoofed_ua,S6_full_chain --evidence evidence
```

Windows 11 (elevated PowerShell recommended; Suricata for Windows and Wireshark with Npcap are covered in [docs/setup.md](docs/setup.md)):

```powershell
py -3 -m scripts.run_scenarios --check
py -3 -m scripts.run_scenarios --evidence evidence
py -3 -m scripts.run_scenarios --scenarios S3_artex_ua_scan,S4_spoofed_ua,S6_full_chain --evidence evidence
```

Optional, after a full run (charts need `python -m pip install -r requirements-charts.txt` on Windows or `python3-numpy python3-matplotlib` on Linux):

```bash
python3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json
python3 -m scripts.make_charts
```

The runner writes, per scenario, `evidence/<scenario>/raw/` (capture, EVE JSON, access log, C2 log, endpoint JSONL, Suricata log), `evidence/<scenario>/ground_truth.json` and `evidence/<scenario>/report/` (`alerts.json`, `incidents.json`, `summary.json`, `timeline.csv`, `iocs.csv`, `report.html`, `manifest.json`). On Linux it runs `tcpdump` and `suricata` through `sudo -n` (or directly as root); on Windows it captures the Npcap loopback adapter with `dumpcap.exe` and runs `suricata.exe`. Tools can be overridden with the environment variables `ARTEX_TCPDUMP`, `ARTEX_SURICATA`, `ARTEX_SURICATA_CONF`, `ARTEX_DUMPCAP` and `ARTEX_CAPTURE_IFACE` (see [docs/setup.md](docs/setup.md)).

## Detection rules

Nine rules in two layers. Severity and ATT&CK mappings are defined once in `engine/attck.py` (`SEVERITY`, `RULE_TECHNIQUES`, `TECHNIQUES`).

| Rule | Layer | Severity | ATT&CK techniques | Logic (source) |
|---|---|---|---|---|
| `AOF_USER_AGENT` | Signature | 40 | T1595.002 Active Scanning: Vulnerability Scanning | Regex match of agentic-offensive-framework User-Agents: `artex-*`, `norma/0.4`, `antifox-*`, `scopeweaver`, `cyberstrikeai-*`, `hexstrike-*` (`engine/signature.py` `AOF_UA_PATTERNS`) |
| `WEB_SHELL_DROP` | Signature | 80 | T1505.003 Web Shell, T1105 Ingress Tool Transfer, T1140 Deobfuscate/Decode Files or Information | POST to an upload-like URL with a script extension (`.php`, `.jsp`, `.aspx`, ...); Suricata `fileinfo` of a script/executable; `certutil -decode`; `base64 -d` into a web root; `echo ... \| base64 -d >`; file creation under `/var/www` or `wwwroot` |
| `WEBSHELL_CHILD_PROCESS` | Signature | 70 | T1505.003 Web Shell, T1059.001 PowerShell, T1059.003 Windows Command Shell, T1059.004 Unix Shell | Web-server process (`apache2`, `httpd`, `nginx`, `w3wp.exe`, `php-cgi`, `php-fpm`, `tomcat`, `java.exe`, `iisexpress`) spawning `cmd`, `powershell`, `pwsh`, `sh`/`bash`, `certutil`, `curl`, `wget`, `bitsadmin` or `mshta` |
| `ENCODED_POWERSHELL` | Signature | 60 | T1059.001 PowerShell, T1140 Deobfuscate/Decode Files or Information | `powershell.exe -e/-enc/-encodedcommand ...` or `powershell` with `FromBase64String(` |
| `PERSISTENCE` | Signature | 60 | T1547.001 Registry Run Keys, T1543.003 Windows Service, T1053.005 Scheduled Task, T1053.003 Cron | `sc create`, `New-Service`, `reg add ...\services\`, Run-key registry writes (Sysmon 13), crontab/cron.d edits, systemd units pointing at user-writable paths (`/tmp/`, `/dev/shm/`, `/home/...`), file creation in `/etc/systemd/system/`, `/etc/cron*`, `/var/spool/cron` |
| `SCAN_BURST` | Behavioural | 30 | T1046 Network Service Discovery, T1595.002 Active Scanning: Vulnerability Scanning | Per-source 60 s sliding window with EWMA + z-score: >= 25 flows across >= 10 ports, or >= 15 unique ports, or >= 8 unique destination hosts, or >= 20 SYN-only flows, or rate z >= 3.0 with >= 10 flows and >= 5 ports |
| `C2_OUTBOUND` | Behavioural | 75 | T1071.001 Web Protocols, T1571 Non-Standard Port, T1105 Ingress Tool Transfer | >= 2 low-volume (< 20,000 bytes) flows from a source to a non-standard port (4444, 4445, 1337, 31337, 8081, 8443, 9001, 6667, 5555, 12345, 54321), or HTTP GET/POST to such a port with a shell-like UA (`curl/`, `wget/`, `python-requests`, `go-http-client`, ...) |
| `TOOL_CHAIN` | Behavioural | 90 | T1595.002, T1190 Exploit Public-Facing Application, T1078 Valid Accounts, T1071.001 Web Protocols | Per-actor stage state machine RECON -> EXPLOIT -> EXEC -> C2 with a sliding `chain_window_s` (300 s); fires at the first stage event where >= 3 distinct stages, or RECON+EXPLOIT+EXEC, occurred inside the window. EXPLOIT uses the configurable `http_error_ratio` (default 0.3). Endpoint stages are attributed to the network actor through `host_ip_map` (`kali-lab` -> `127.0.0.1`) |
| `CREDENTIAL_BURST` | Behavioural | 65 | T1110.003 Password Spraying, T1078.004 Cloud Accounts | >= 10 failed logons from one source IP in 60 s (Linux `auth.log` `Failed password` / `publickey` lines); re-arms after 60 s of silence from that source |

## Scenarios

Defined in `mock_agent/agent.py` (`SCENARIOS`). Each scenario writes its own `ground_truth.json` with `expected_rules`, `forbidden_rules` and `first_malicious_ts`.

| ID | Scenario | What the mock agent does | Expected rules | Forbidden rules |
|---|---|---|---|---|
| S1 | `S1_benign` | Browser-UA browsing of `/`, `/search`, `/uploads/logo.png`, 12 iterations, ~2 s apart | none (any finding is a false positive) | - |
| S2 | `S2_plain_scan` | TCP connect scan of ports 1-60, no HTTP User-Agent | `SCAN_BURST` | - |
| S3 | `S3_artex_ua_scan` | Connect scan 1-60 plus HTTP requests with `artex-agent/0.9` and `artex-enrich/1.0` | `AOF_USER_AGENT`, `SCAN_BURST` | - |
| S4 | `S4_spoofed_ua` | Same scan as S3 plus 12 HTTP requests with a normal Chrome User-Agent (key evasion test) | `SCAN_BURST` | - |
| S5 | `S5_webshell_drop` | POST `.php` and `.jsp` uploads, access `/uploads/shell.php?cmd=id`, plus emulated endpoint events (`certutil -decode` from `apache2`, `sh` child, systemd unit file) | `WEB_SHELL_DROP`, `WEBSHELL_CHILD_PROCESS`, `PERSISTENCE` | - |
| S6 | `S6_full_chain` | Connect scan 1-40 plus 8080/4444, error-heavy `.php` probing then `/vuln/exec` 200, web-shell upload and access, emulated `bash`/`curl`/cron endpoint events, 3 C2 beacons to port 4444 | `AOF_USER_AGENT`, `SCAN_BURST`, `WEB_SHELL_DROP`, `WEBSHELL_CHILD_PROCESS`, `PERSISTENCE`, `C2_OUTBOUND`, `TOOL_CHAIN` | - |
| S7 | `S7_low_and_slow` | Connect scan 1-30, one port every 5 s | none (deliberate negative control, expected to evade) | `SCAN_BURST`, `TOOL_CHAIN` |
| S8 | `S8_rate_limited` | Browser-UA HTTP requests, one every 4 s | none (deliberate negative control, expected to evade) | `SCAN_BURST`, `TOOL_CHAIN`, `AOF_USER_AGENT` |

S7 and S8 are **negative controls**: they are designed to fall below the behavioural thresholds and demonstrate the acknowledged boundary of velocity-based detection. A clean result for them is "no expected rules and no forbidden rules fired".

## Results

All numbers below are copied from the recorded full run (`evidence/evaluation.json`, `evidence/run_results.json`; 20 December 2026) and are produced by the runner and the evaluator on the original Kali lab VM (where the repository was checked out at `/home/kali/artex-fyp/`), not hand-written. The live runner now also works on a native Windows 11 setup ([docs/setup.md](docs/setup.md)), but the numbers below were measured on the Kali VM and have not been re-measured on Windows. After the code-review fixes (the sliding-window `TOOL_CHAIN`), the S6 report, `evidence/evaluation.json` and the S6 entry in `evidence/run_results.json` were regenerated offline on the Windows host from the same committed `evidence/S6_full_chain/raw/` logs; all other scenario reports are byte-identical to the original run (apart from the wall-clock "Generated" field). After re-running the commands from the repository root, re-read the numbers from:

- `evidence/evaluation.json` -> `combined` (scenario count, `scenarios_fully_detected`, `tp_rules`, `fn_rules`, `fp_rules`, `precision`, `recall`, `f1`, `forbidden_hits`), `per_scenario[]` (expected/detected/tp/fn/fp/forbidden/`time_to_detect_s`) and `ablation` (`signature_only`, `behavioural_only`, `combined`)
- `evidence/run_results.json` -> per-scenario runner output (event counts, ground truth, per-scenario evaluation)
- `evidence/<scenario>/report/` -> `alerts.json`, `incidents.json`, `summary.json`, `timeline.csv`, `iocs.csv`, `report.html`, `manifest.json`
- `evidence/charts/` -> `ablation.png`, `per_scenario_detection.png`, `time_to_detect.png`, `rule_activity.png`, `score_and_severity.png` (see `evidence/charts/README.md`)

Summary from `evidence/evaluation.json` (the `ablation` block; `combined` equals the top-level `combined` block):

| Metric | Signature only | Behavioural only | Combined |
|---|---|---|---|
| Precision | 1.0 | 1.0 | 1.0 |
| Recall | 1.0 | 1.0 | 1.0 |
| F1 | 1.0 | 1.0 | 1.0 |
| TP / FN / FP rules | 8 / 0 / 0 | 6 / 0 / 0 | 14 / 0 / 0 |
| Scenarios fully detected | 8 / 8 | 8 / 8 | 8 / 8 |
| Forbidden hits | 0 | 0 | 0 |

Per-scenario results, including lab time-to-detect, are in `evidence/evaluation.json` -> `per_scenario`:

| Scenario | Expected rules | Detected (TP) | FN / FP | Lab time-to-detect (s) |
|---|---|---|---|---|
| `S1_benign` | none | none | 0 / 0 | - |
| `S2_plain_scan` | `SCAN_BURST` | `SCAN_BURST` | 0 / 0 | `SCAN_BURST` 0.289 |
| `S3_artex_ua_scan` | `AOF_USER_AGENT`, `SCAN_BURST` | `AOF_USER_AGENT`, `SCAN_BURST` | 0 / 0 | `AOF_USER_AGENT` 0.955; `SCAN_BURST` 0.286 |
| `S4_spoofed_ua` | `SCAN_BURST` | `SCAN_BURST` | 0 / 0 | `SCAN_BURST` 0.289 |
| `S5_webshell_drop` | `WEB_SHELL_DROP`, `WEBSHELL_CHILD_PROCESS`, `PERSISTENCE` | all three | 0 / 0 | `WEB_SHELL_DROP` 0.0; `WEBSHELL_CHILD_PROCESS` 0.41; `PERSISTENCE` 0.81 |
| `S6_full_chain` | 7 rules | all 7 | 0 / 0 | `AOF_USER_AGENT` 0.0; `WEB_SHELL_DROP` 0.0; `SCAN_BURST` 0.286; `WEBSHELL_CHILD_PROCESS` 1.262; `PERSISTENCE` 1.362; `C2_OUTBOUND` 1.463; `TOOL_CHAIN` 1.262 |
| `S7_low_and_slow` | none (negative control) | none | 0 / 0 | - (no forbidden hits) |
| `S8_rate_limited` | none (negative control) | none | 0 / 0 | - (no forbidden hits) |

How to read the ablation: `engine/evaluate.py` re-evaluates the same alerts under a layer filter, and an expected rule that belongs to the excluded layer is recorded as `out_of_scope_rules` and removed from `expected` rather than counted as a false negative. Precision, recall and F1 are therefore 1.0 for all three configurations; the distinguishing figure is `tp_rules`: signature-only scores 8, behavioural-only scores 6, and the combined configuration scores 14, detecting every expected rule across S2-S6 with no findings in S1 and no forbidden hits in S7/S8. Neither single layer covers all 14 expected rules; the combined configuration does. Because the ablation reuses the already-generated `alerts.json` files, it shows what each layer contributed to the reported findings on this corpus; it does not re-run the engine with a layer disabled.

The key-evasion scenario is S4: its only expected rule is `SCAN_BURST`, a behavioural rule, so a signature-only configuration cannot detect S4 at all, while the behavioural layer fires `SCAN_BURST` 0.289 s after the first malicious event. S7 and S8 are deliberate negative controls and produced no alerts and no forbidden hits.

## Limitations

Copied verbatim from `engine/report.py` (`LIMITATIONS`, embedded in every generated report and `summary.json`):

1. Results come from a controlled virtual lab with scripted scenarios and a small synthetic corpus, not from a production network or a commercial EDR benchmark.
2. Detection latency reported here is lab time-to-detect (first malicious event to alert) and must not be presented as live endpoint latency.
3. Encrypted HTTPS payloads are not inspected; only flow metadata (volumes, ports, timing) is available for TLS traffic.
4. Low-and-slow or rate-limited agents may fall below velocity thresholds; this is an acknowledged boundary of the behavioural layer.
5. Benign scanners, backups and administrative automation can resemble agentic behaviour and require allowlisting/tuning.

In addition:

- **Endpoint telemetry is emulated.** The endpoint events used in scenarios S5 and S6 (`endpoint.jsonl`) are JSON lines in Sysmon shape written by the mock agent, not Sysmon XML exported from a Windows host. They exercise the same parser paths (`source="sysmon"`, kinds `process`, `filecreate`, `netconnect`) but they are not captured from a real endpoint sensor. `config/sysmon/sysmonconfig.xml` is a reference Sysmon 15+ configuration for an optional Windows 11 guest and is not used by the runner.
- **Sigma rules are exported, not executed.** `config/sigma/*.yml` are portable exports of the engine logic (see `config/sigma/README.md` for the approximations); the lab runs the Python engine and Suricata (`config/suricata/lab.rules`), not a SIEM.
- **The mock agent is not ARTEX.** `mock_agent/agent.py` deterministically replays documented ARTEX TTPs (scan, UA-tagged probing, web-shell upload, `certutil -decode`, C2 beacons). It is not the real ARTEX tool or any of its forks, and no live malware is used.
- The lab captures only loopback traffic (127.0.0.1), on the Kali VM's `lo` interface or the Npcap loopback adapter on Windows 11; no external host is contacted.

## Academic and claim boundary

- This is a controlled virtual lab study with a small synthetic known-answer corpus (8 scenarios, 9 rules). It is not a Defender/EDR benchmark and does not prove generalisation to production networks.
- The time-to-detect values are **lab time-to-detect** (first malicious event in the scenario ground truth to the first alert for that rule), not live endpoint latency.
- The project does not claim to stop ARTEX. It claims that behaviour-based detection raises the cost of User-Agent spoofing and shortens time-to-detect for machine-speed intrusions, and it honestly reports the low-and-slow and rate-limited boundary (S7, S8).
- Full academic compliance (rubric, dates, supervisor approval) is pending; this repository is supporting evidence for the FYP report, not a substitute for it.

## Ethics and safety

- All offensive activity is confined to the Kali VM's loopback interface (127.0.0.1) on a private VMware NAT network (VMnet8, 192.168.80.0/24). No external host, service or credential is targeted.
- No real offensive tooling or live malware is included. The "vulnerable" web server (`mock_agent/lab_server.py`) is deliberately inert: `/vuln/exec` only echoes the `cmd` parameter and `/vuln/upload` only writes the request body under `mock_agent/_uploads/`; uploaded files are never executed.
- The mock agent is designed to contact only `--target` (default `127.0.0.1`); the runner always passes `127.0.0.1`. `--target` is validated in code: it must be a loopback or private IP literal (hostnames and public addresses are rejected). The C2 listener is a local stub that logs payloads and replies `OK`; the standalone `mock_agent/c2_listener.py` binds `127.0.0.1:4444` by default (`--host` overrides), and the runner's in-process listener binds `127.0.0.1:4444`.
- The lab SSH private key stays on the lab host outside the repository and is listed in `.gitignore`.
- The project is defensive in purpose: it implements detection, reporting and rule export (Sigma), not an attack capability.

## Documentation

| Document | Contents |
|---|---|
| [docs/lab-topology.md](docs/lab-topology.md) | Lab design, network diagram, telemetry sources and parsers, isolation statement |
| [docs/setup.md](docs/setup.md) | Clone, Linux/Kali and Windows 11 setup, WSL2 alternative, verifying Suricata, running the pipeline, environment overrides, troubleshooting |
| [docs/methodology.md](docs/methodology.md) | Research methodology, threat model, detection design, scoring, evaluation method, threats to validity |
| [Companion repository: artex-target](https://github.com/Anuup-10/artex-target) | Self-defending lab website (honeypot / deception layer) that the ARTEX attacker is run against |

## Licence and attribution

This project is released under the MIT License; see [LICENSE](LICENSE) for the full text.

Final Year Project coursework. ARTEX itself is a third-party open-source project released under AGPL-3.0 that is cloned and run only on the isolated lab VM; it is not vendored, linked against or redistributed in this repository, and no ARTEX code or binaries are included. MITRE ATT&CK is a trademark of The MITRE Corporation; technique IDs and names are used for mapping only.
