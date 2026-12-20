# Viva Demo Script (5-8 minutes)

A live walkthrough on the Kali VM. Everything runs from the repository root (the cloned `artex-defence` directory; see [setup.md](setup.md)). The demo is defensive only: loopback traffic, mock services, no external targets.

## Before the viva (rehearsal checklist)

Run the full pipeline once so the evidence, evaluation and charts exist and are consistent:

```bash
cd artex-defence    # or wherever you cloned the repository
python3 -m unittest discover -s tests -v
python3 -m scripts.run_scenarios --evidence evidence
python3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json
python3 -m scripts.make_charts
```

Keep two terminals open: **Terminal A** for commands, **Terminal B** for viewing reports (`python3 -m http.server` or `xdg-open`). Check that `evidence/evaluation.json` and `evidence/charts/*.png` exist, and write the headline numbers on a cue card (see "Numbers to have on hand" below). Remember that re-running a subset with `--scenarios` replaces `evidence/run_results.json`; if you demo only S3/S4/S6, the per-scenario folders for the others are untouched but `run_results.json` will list only the subset. Either re-run all scenarios after the demo or keep a copy of the full `run_results.json`.

## Step 1 - Tests (about 30 seconds)

```bash
python3 -m unittest discover -s tests -v
```

**Show:** `Ran 111 tests ... OK` from the original 6 test modules (`test_engine`, `test_ingest_extra`, `test_correlate`, `test_evaluate`, `test_report`, `test_sigma`; under 1 s on the Kali VM, about 3.5 s on the Windows host), plus the tests in `test_runner_platform.py` added by the platform-support change.

**Talking points:**
- The engine is Python standard library only; the tests cover the ingest parsers (Suricata EVE, Sysmon XML, access log, auth log), every signature rule with a positive and a negative case, every behavioural rule, the tool-chain state machine with and without the asset-inventory map, correlation and the report writers.
- Each negative test is a real false-positive scenario: benign browser UAs, `certutil -hashfile`, `python3` spawned by Apache, slow scans, single C2-like flows, standard-port traffic, HTTP keep-alive bursts to one port.

## Step 2 - UA spoofing: S3 vs S4 (about 60-90 seconds)

This is the key experiment: same scan behaviour, different User-Agent.

```bash
python3 -m scripts.run_scenarios --scenarios S3_artex_ua_scan,S4_spoofed_ua --evidence evidence
```

**Show:** the two lines printed by the runner, e.g. for S3 `tp=['AOF_USER_AGENT', 'SCAN_BURST']` and for S4 `tp=['SCAN_BURST']`. In the recorded full run (`evidence/evaluation.json`): S3 detected `['AOF_USER_AGENT', 'SCAN_BURST']` with `ttd={'AOF_USER_AGENT': 0.955, 'SCAN_BURST': 0.286}`; S4 detected `['SCAN_BURST']` with `ttd={'SCAN_BURST': 0.289}`; both with `fn=[]`, `fp=[]`, `forbidden=[]`.

Now demonstrate what a signature-only detector would see, by re-analysing the captured S4 evidence with only the signature layer:

```bash
python3 -m engine analyse -i evidence/S4_spoofed_ua/raw -o /tmp/s4-signature-only --layers signature
python3 -m engine analyse -i evidence/S4_spoofed_ua/raw -o /tmp/s4-behavioural --layers behavioural
```

**Show:** signature-only on S4 prints `findings=0` (no `AOF_USER_AGENT`); behavioural prints `SCAN_BURST`. (Compare with S3 signature-only, which does flag `AOF_USER_AGENT`.)

**Talking points:**
- S3 sends `artex-agent/0.9` and `artex-enrich/1.0`; S4 sends the same connect scan and probing with a normal Chrome User-Agent.
- A detector built on the published Elastic UA rule catches S3 and misses S4 completely. The behavioural layer sees 60 connect attempts to 60 ports in a few seconds and fires `SCAN_BURST` regardless of the header.
- This is the answer to "why not just block the User-Agent?": the agent can change it in one line; the scan velocity cannot be hidden without slowing down, which is the S7/S8 boundary.

## Step 3 - Full chain S6 (about 60-90 seconds)

```bash
python3 -m scripts.run_scenarios --scenarios S6_full_chain --evidence evidence
```

**Show:** the runner line for S6 (`tp=[...]`, `ttd={...}`) listing the expected rules (`AOF_USER_AGENT`, `SCAN_BURST`, `WEB_SHELL_DROP`, `WEBSHELL_CHILD_PROCESS`, `PERSISTENCE`, `C2_OUTBOUND`, `TOOL_CHAIN`) and the lab time-to-detect per rule. In the recorded full run (`evidence/run_results.json`):

```
events=137 tp=['AOF_USER_AGENT', 'C2_OUTBOUND', 'PERSISTENCE', 'SCAN_BURST', 'TOOL_CHAIN', 'WEBSHELL_CHILD_PROCESS', 'WEB_SHELL_DROP'] fn=[] fp=[] forbidden=[] ttd={'AOF_USER_AGENT': 0.0, 'C2_OUTBOUND': 1.463, 'PERSISTENCE': 1.362, 'SCAN_BURST': 0.286, 'TOOL_CHAIN': 2.065, 'WEBSHELL_CHILD_PROCESS': 1.262, 'WEB_SHELL_DROP': 0.0}
```

**Talking points:**
- S6 follows the ARTEX chain: connect scan of ports 1-40 plus 8080 and 4444, 12 error-heavy `.php` probes then a 200 on `/vuln/exec`, web-shell upload and access, emulated endpoint events (`bash -c curl` child of `apache2`, `/etc/cron.d/artex_persist`, `curl` netconnect to 127.0.0.1:4444), and three C2 beacons to port 4444.
- The `TOOL_CHAIN` state machine sees RECON -> EXPLOIT -> EXEC -> C2 for actor `127.0.0.1` within the 300 s chain window. The endpoint events are attributed to `127.0.0.1` through `host_ip_map` (`kali-lab` -> `127.0.0.1`); without that inventory mapping the endpoint host would be a separate actor and the chain would not form.
- Be honest about the emulated endpoint telemetry: S6's endpoint events are JSON lines in Sysmon shape written by the mock agent, not a Windows Sysmon sensor.

## Step 4 - Incident report (about 60 seconds)

```bash
python3 -m engine analyse -i evidence/S6_full_chain/raw -o evidence/S6_full_chain/report --scenario S6_full_chain
ls evidence/S6_full_chain/report
```

Open `evidence/S6_full_chain/report/report.html` in a browser (for example `python3 -m http.server 8000` in Terminal B and browse to `http://127.0.0.1:8000/evidence/S6_full_chain/report/report.html`; on the VM desktop `xdg-open evidence/S6_full_chain/report/report.html`).

**Show:**
- Summary by rule with layer, severity and MITRE ATT&CK technique names.
- The incident heading with its ID, risk score and severity band (capped at 100), actors, related indicators, techniques.
- The findings table (time UTC, rule, layer, severity, actor, summary) and the expandable event timeline.
- The Limitations list at the bottom (always embedded).

Also show the machine-readable outputs:

```bash
python3 -c "import json;d=json.load(open('evidence/S6_full_chain/report/incidents.json'));print(len(d),[(i['incident_id'],i['score'],i['severity'],i['rules']) for i in d])"
head -n 12 evidence/S6_full_chain/report/iocs.csv
head -n 8 evidence/S6_full_chain/report/timeline.csv
```

**Talking points:**
- `incidents.json` holds the clustered incidents: findings that share an actor or related indicator within 300 s are unioned (union-find), the score is the sum of distinct rule severities capped at 100, bands are CRITICAL >= 85, HIGH >= 60, MEDIUM >= 35, LOW below 35.
- `iocs.csv` lists IPs, domains, URLs, User-Agents and command lines seen in the incident evidence, each with a SHA-256 hash for dedupe and integrity; cells are prefixed against spreadsheet formula injection.
- `timeline.csv` is the event timeline reconstructed from all telemetry sources for the incident window.
- `manifest.json` records SHA-256 and byte size of every generated file.

## Step 5 - Evaluation and ablation (about 60 seconds)

```bash
python3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json
```

**Show:** the printed summary line (`scenarios=... tp=... fn=... fp=... precision=... recall=... f1=...`) and the per-scenario lines. Then open `evidence/evaluation.json`:

```bash
python3 -c "import json;d=json.load(open('evidence/evaluation.json'));print(json.dumps(d['ablation'],indent=2))"
```

**Talking points:**
- Combined result: 8 of 8 scenarios fully detected; `tp_rules` 14, `fn_rules` 0, `fp_rules` 0; precision 1.0, recall 1.0, F1 1.0; `forbidden_hits` 0 (from `evidence/evaluation.json` -> `combined`).
- Ablation on the same alerts: signature-only `tp_rules` 8, behavioural-only `tp_rules` 6, combined `tp_rules` 14; all three report `fn_rules` 0, `fp_rules` 0, precision 1.0, recall 1.0, F1 1.0, `scenarios_fully_detected` 8 and `forbidden_hits` 0. The single layers score 1.0 because expected rules from the excluded layer are removed from `expected` as `out_of_scope_rules` rather than counted as false negatives; the `tp_rules` count is the figure that shows neither layer alone covers all 14 expected rules.
- S7 (`S7_low_and_slow`, one port every 5 s) and S8 (`S8_rate_limited`, one request every 4 s with a browser UA) are deliberate negative controls: the expected result is no expected rules and no forbidden hits, which shows the boundary honestly rather than inflating recall.
- Lab time-to-detect per rule is `first alert timestamp - first_malicious_ts` from the scenario ground truth; it is lab time-to-detect, not live endpoint latency.

## Step 6 - Charts (about 30 seconds)

```bash
ls evidence/charts
```

Open in an image viewer (`xdg-open evidence/charts/ablation.png`, etc.):

| Chart | What to point out |
|---|---|
| `ablation.png` | Precision / recall / F1 for signature-only, behavioural-only, combined |
| `per_scenario_detection.png` | Expected vs detected rules per scenario, showing S4 caught only by behaviour and S7/S8 with no alerts |
| `time_to_detect.png` | Lab time-to-detect per rule and scenario (not live latency) |
| `rule_activity.png` | How many findings each rule produced per scenario |
| `score_and_severity.png` | Incident risk score and severity band per scenario |

## Step 7 - Sigma export (optional, 15 seconds)

```bash
python3 -m engine sigma -o config/sigma
ls config/sigma
```

**Talking points:** the nine detections are also exported as Sigma YAML rules so they can be ported to a SIEM (Wazuh, Security Onion); the exported rules are simplified translations of the Python logic (for example `scan_burst.yml` and `tool_chain.yml` are approximations of the stateful logic) and should be tuned before production use.

## Numbers to have on hand

Write these from the final `evidence/evaluation.json` and `evidence/run_results.json` before the viva (do not quote from memory). The values below are from the recorded full run (`evidence/evaluation.json`, `evidence/run_results.json`):

| Item | Value |
|---|---|
| Combined precision / recall / F1 | 1.0 / 1.0 / 1.0 (8 scenarios, `tp_rules` 14, `fn_rules` 0, `fp_rules` 0, `forbidden_hits` 0) |
| Signature-only precision / recall / F1 | 1.0 / 1.0 / 1.0 (`tp_rules` 8, `fn_rules` 0, `fp_rules` 0) |
| Behavioural-only precision / recall / F1 | 1.0 / 1.0 / 1.0 (`tp_rules` 6, `fn_rules` 0, `fp_rules` 0) |
| Scenarios fully detected | 8 / 8 (all three configurations) |
| S4 detected rules | `['SCAN_BURST']`, lab time-to-detect 0.289 s |
| S6 lab time-to-detect | `AOF_USER_AGENT` 0.0; `WEB_SHELL_DROP` 0.0; `SCAN_BURST` 0.286; `WEBSHELL_CHILD_PROCESS` 1.262; `PERSISTENCE` 1.362; `C2_OUTBOUND` 1.463; `TOOL_CHAIN` 2.065 |
| S1 false positives | none (`fp_rules` `[]`; no alerts) |
| S7/S8 forbidden hits | none (`forbidden_hit` `[]` for both; no alerts) |

## Anticipated examiner questions

**Why not just block the User-Agent?**
Because the User-Agent is attacker-controlled. Elastic's own rule matches a fixed list, and Elastic notes that agents self-report in only a fraction of traffic. S4 demonstrates it: the same behaviour with a Chrome UA produces zero signature findings. Blocking the known UAs is cheap and worth keeping as one layer, but it raises the bar only slightly; the behavioural layer is what catches the spoofed case.

**Is this real ARTEX?**
No. The real ARTEX repository was deleted on 8 October 2026 and its forks are untrusted third-party code. `mock_agent/agent.py` is a deterministic Python simulator that replays documented ARTEX TTPs (scan, UA-tagged probing, web-shell upload, `certutil -decode`, C2 beacon) with ground-truth labels so the evaluation is reproducible. No live malware is used, and the project states this as a limitation.

**Why do S7 and S8 evade, and why is that acceptable?**
S7 scans one port every 5 s and S8 sends one request every 4 s with a browser UA, both below the 60 s velocity thresholds (25 flows across 10 ports, 15 unique ports, 8 hosts, 20 SYN-only, z >= 3.0). Any velocity detector has a floor; slowing down to evade it also slows the attacker down and stretches the attack window, which gives defenders more time. They are included as negative controls so the boundary is shown rather than hidden, and they are not counted as false negatives in the positive scenarios. The report lists this as a limitation and future work could add longer-horizon baselines or automation-regularity features.

**How is the risk score computed?**
For each incident cluster (findings linked by a shared actor or related indicator within 300 s), the score is the sum of the severities of the distinct rules in the cluster, capped at 100. Severities come from `engine/attck.py` (for example `TOOL_CHAIN` 90, `WEB_SHELL_DROP` 80, `C2_OUTBOUND` 75, `SCAN_BURST` 30). Bands: CRITICAL >= 85, HIGH >= 60, MEDIUM >= 35, LOW below 35.

**What is "lab time-to-detect"?**
For each detected expected rule, the difference between the first alert timestamp for that rule and the scenario's `first_malicious_ts` recorded in `ground_truth.json`. It is measured from a scripted scenario on loopback with offline Suricata replay, so it must not be presented as live endpoint latency. It is a lower bound on what a live deployment with flow timeouts and real sensors would see.

**What does the ablation show?**
Evaluating the same alerts with only signature rules, only behavioural rules, and all rules. In `evidence/evaluation.json`: signature-only `tp_rules` 8, behavioural-only `tp_rules` 6, combined `tp_rules` 14; all three report `fn_rules` 0, `fp_rules` 0, precision 1.0, recall 1.0, F1 1.0, `scenarios_fully_detected` 8 and `forbidden_hits` 0. The precision/recall/F1 values are all 1.0 because an expected rule that belongs to the excluded layer is recorded as `out_of_scope_rules` and removed from `expected` rather than counted as a false negative, so the `tp_rules` count is the figure to quote: 8 is the number of signature-layer expected rules across S3, S5 and S6, and 6 is the number of behavioural-layer expected rules across S2, S3, S4 and S6. Neither single layer covers all 14 expected rules; the combined configuration detects all 14 across S2-S6. The ablation reuses the already-generated alerts rather than re-running the engine with a layer disabled, so quote it as the contribution of each layer to the reported findings on this corpus.

**How does the engine know endpoint events and network events are the same actor?**
Through the asset-inventory map `host_ip_map` (`kali-lab` -> `127.0.0.1` by default, overridable via `--config`). Endpoint findings carry the mapped IP as a related indicator, and the `TOOL_CHAIN` state machine resolves the endpoint hostname to that IP so RECON/EXPLOIT (network) and EXEC/C2 (endpoint) stages merge into one actor. Without the map, the endpoint host is a separate actor and cannot form the chain (unit test `test_tool_chain_endpoint_merged_via_inventory`).

**Why Suricata offline replay instead of live capture?**
Offline replay of the completed pcap is deterministic and avoids waiting for Suricata's flow timeouts (closed TCP flows are otherwise only emitted after `flow-timeouts.tcp.closed`). The same rules (`config/suricata/lab.rules`) run either way. The trade-off is that it is not a live-sensor measurement, which is noted under threats to validity.

**Is the endpoint telemetry real Sysmon?**
No. In S5 and S6 the endpoint events are emulated JSON lines in Sysmon shape written by the mock agent (`source: sysmon`, kinds `process`, `filecreate`, `netconnect`). The XML parser (`events_from_sysmon`) is implemented and unit-tested for real Sysmon EventIDs 1, 3, 11, 13, 22, 19-21, but the current corpus does not include a Windows host.

**Why is CREDENTIAL_BURST in the rule list if no scenario triggers it?**
The auth-log parser and the rule are implemented and unit-tested (`test_credential_burst`, `test_credential_burst_negative`), and the technique mapping (T1110.003, T1078.004) is in `engine/attck.py`. The S1-S8 corpus runs on loopback without an SSH authentication log, so it is not part of the scenario evaluation; this is listed as a limitation and a natural extension.

**How do you know the result isn't overfitted to the scenarios?**
You cannot fully know from 8 scripted scenarios; it is a threat to validity. The thresholds follow the public reporting (machine-speed bursts, short C2 beacons, the ARTEX chain) and the unit tests include negative cases that mirror benign traffic (keep-alive browsing, slow scans, `certutil -hashfile`, benign browser UAs), but the corpus is small and synthetic and the README and report do not claim generalisation to production.
