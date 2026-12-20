# FYP Report Outline (BCS Guidelines Structure)

Working title: **Behavioural Detection of Agentic Offensive Frameworks (ARTEX-Class) in a Virtualised Lab**.

Formatting per the BCS FYP guidelines: APA 7th edition references, 40-60 pages, A4, Times New Roman 12 pt, 1.5 or double spacing, chapter headings 14 pt bold uppercase centred, page numbers. Each chapter below lists its sections, the content to write, the repository evidence it draws on, and the diagrams/tables to include. Measured evaluation numbers are filled in from `evidence/evaluation.json` (recorded full run of 20 December 2026); markers `[verify]` and `[student to write]` still require checking or the student's own writing before submission.

## Chapter 1 - Introduction

| Section | Content | Evidence / source |
|---|---|---|
| 1.1 Background | Rise of LLM-driven agentic offensive frameworks (AOFs); ARTEX as the flagship example; shift from "AI-assisted" to machine-speed autonomous intrusion | Literature: CISA alert, FBI FLASH, Elastic Security Labs, Unit 42, Microsoft, CrowdStrike, DIVD |
| 1.2 Problem statement | Existing public detection for ARTEX is a User-Agent signature; agents self-report only in a fraction of traffic and can trivially change their UA; signature-only detection is therefore evaded | README "ARTEX threat context"; scenario S4 design |
| 1.3 Aim and objectives | Aim: design, implement and evaluate a behavioural detection prototype for ARTEX-class activity in a virtualised lab. Objectives: (1) review AOF threat landscape and ATT&CK mapping; (2) design a two-layer detection engine with correlation and scoring; (3) implement a reproducible isolated lab with a mock agent; (4) evaluate rule-level precision/recall/F1, ablation and lab time-to-detect; (5) document limitations and boundary | README; `docs/methodology.md` |
| 1.4 Scope and delimitations | Loopback-only Kali lab, 8 scenarios, 9 rules, Linux/Suricata sensor, emulated endpoint telemetry in S5/S6, no HTTPS payload inspection, no real ARTEX | README Limitations; `docs/methodology.md` section 5 |
| 1.5 Ethical and legal considerations | Isolated private network, no external targets, no live malware, inert mock services, key handling | README "Ethics and safety"; `docs/lab-topology.md` section 6 |
| 1.6 Report structure | One paragraph per chapter | - |

## Chapter 2 - Literature Review

| Section | Content | Key points |
|---|---|---|
| 2.1 Information security fundamentals | CIA triad applied to the lab assets; defence in depth; detection vs prevention | CIA triad; confidentiality, integrity and availability of the lab web app, endpoint and evidence |
| 2.2 Security frameworks | NIST Cybersecurity Framework 2.0 (Govern, Identify, Protect, Detect, Respond, Recover) mapped to the project; NIST SP 800-61r3 incident response lifecycle (Prepare; Detect and Respond) used for the incident report and timeline; NIST SP 800-137/continuous monitoring if relevant | Place the engine's "Detect" function in the CSF 2.0 functions; map the report/timeline to 800-61r3 |
| 2.3 MITRE ATT&CK | Enterprise matrix, technique/sub-technique IDs, tactics; why ATT&CK is used for rule tagging and coverage; STIX if relevant | `engine/attck.py` `TECHNIQUES` and `RULE_TECHNIQUES`; T1595.002, T1046, T1190, T1505.003, T1105, T1140, T1059.001/.003/.004, T1078, T1078.004, T1110.003, T1071.001, T1571, T1547.001, T1543.003, T1053.003/.005 |
| 2.4 OWASP and web application security | OWASP Top 10 categories relevant to the lab: A01 Broken Access Control, A02 Cryptographic Failures (not covered), A03 Injection, A05 Security Misconfiguration, A06 Vulnerable and Outdated Components; unrestricted upload and command injection as the simulated weaknesses | `mock_agent/lab_server.py` docstring and endpoints `/vuln/exec`, `/vuln/upload` |
| 2.5 Threat modelling | STRIDE (Microsoft) and DFD-based threat modelling; how it informs the rule set | Shostack, *Threat Modeling: Designing for Security*; `docs/methodology.md` section 2.2 |
| 2.6 Detection engineering | Signature vs anomaly/behavioural detection; IDS/IPS (Suricata), Sigma as a portable rule format, SIEM (Wazuh, Security Onion as context); sliding windows, EWMA and z-score; union-find clustering | `engine/signature.py`, `engine/behaviour.py`, `engine/correlate.py`, `engine/sigma_export.py`, `config/suricata/lab.rules` |
| 2.7 ARTEX and the agentic offensive framework landscape | Timeline and incidents (below); ARTEX architecture (Go, planner -> worker); forks and related AOFs; exposure statistics (Censys 1,465 hosts; Reveal Labs 3,447 hosts, 9.5% running another AOF; 12,000+ forks/copies) | See the timeline table below |
| 2.8 Existing detections and the gap | Elastic rule "Potential Agentic Offensive Frameworks User Agent" with its UA list; CISA recommendations (high-volume bursts, outbound anomalies, centralised tamper-protected SIEM, AOF-specific IR playbooks); DIVD detection took 15 min but triage 19 h and isolation ~28 h | Elastic Security Labs; CISA alert; DIVD case study; gap statement in Chapter 1 |
| 2.9 Summary and research gap | No public behavioural detection with a reproducible evaluation for ARTEX-class activity; the FYP addresses that gap | - |

### ARTEX timeline table (for section 2.7)

| Date | Event |
|---|---|
| 26 Jul 2026 | ARTEX open-sourced (Go, LLM-driven planner/worker AOF) `[verify exact date/source]` |
| 8 Oct 2026 | ARTEX repository deleted; 12,000+ forks/copies continue to circulate `[verify]` |
| 21 Oct 2026 | Microsoft Security Blog reporting on Storm-3358 / Storm-0940 activity `[verify date]` |
| 13 Nov 2026 | FBI FLASH: intrusion stages automated at machine speed; privileged access in under 3 hours in some cases `[verify FLASH number]` |
| 15 Nov 2026 | Reveal Labs / ExtraHop exposure research (3,447 hosts, 9.5% also running another AOF) `[verify]` |
| 30 Nov 2026 | CISA alert "Defending Against Malicious Use of Agentic Offensive Frameworks" |
| 8 Dec 2026 | CISA alert updated |
| (2026) | DIVD breach via Zammad CVE-2026-102489 and CVE-2026-102490: root in ~19 min, 990 generated payloads, rogue API key `artex-i13033`, admin account `artex.ops@divd[.]nl`, systemd/cron persistence, ARP poisoning pivot; alert in 15 min, triage 19 h, isolation ~28 h `[verify dates/details]` |
| (2026) | Unit 42: ~58 hosts in ~36 h, web shells via `echo ... \| certutil -decode`, recon scripts prefixed `artex` `[verify]` |
| (2026) | CrowdStrike Vapor Panda: ~200 organisations, 14 countries, 11 days `[verify]` |
| (2026) | Microsoft Storm-0940: 2,250+ M365 tenants targeted with stolen ConnectWise credentials `[verify]` |
| (2026) | Elastic Security Labs rule "Potential Agentic Offensive Frameworks User Agent" with UAs `artex-agent`, `artex-judge-*`, `artex-enrich/*`, `norma/0.4`, `antifox-enrich/1.0`, `scopeweaver`, `CyberStrikeAI-WebShell/1.0`, `HexStrike-HTTP-Framework/1.0`, `HexStrike-BrowserAgent/1.0` |

## Chapter 3 - Methodology

| Section | Content | Evidence / source |
|---|---|---|
| 3.1 Research approach | Design science: problem -> objectives -> design/development -> demonstration -> evaluation -> communication; why a lab prototype with scripted scenarios is appropriate | `docs/methodology.md` section 1 |
| 3.2 Offensive methodology (attack side) | PTES phases (pre-engagement, intelligence gathering, threat modelling, vulnerability analysis, exploitation, post-exploitation, reporting) mapped to the mock agent scenarios; OSSTMM as an alternative reference | `mock_agent/agent.py` scenarios S1-S8 |
| 3.3 Digital forensics process | Identification, preservation, analysis, reporting; evidence hashing (SHA-256 manifest), timeline reconstruction, IOC extraction | `engine/report.py` (`manifest.json`, `iocs.csv`, `timeline.csv`) |
| 3.4 Incident response lifecycle | NIST SP 800-61r3: preparation (lab build, snapshots, rules), detection and response (engine alerts, incident report, Sigma export, future SIEM/SOAR integration); contrast with DIVD's triage time | `engine/report.py`; `docs/methodology.md` |
| 3.5 Threat modelling | Data flow diagram of the lab (telemetry sources -> ingest -> layers -> correlate -> report), trust boundaries, attack surface (web app, SSH, loopback services), STRIDE-lite table, ATT&CK mapping of the nine rules | `docs/lab-topology.md`; `docs/methodology.md` section 2 |
| 3.6 Lab design and isolation | VMware host -> Kali VM 192.168.80.128 on VMnet8 NAT; loopback-only scenario traffic; mock web server 127.0.0.1:8080, C2 listener 127.0.0.1:4444; tcpdump on lo; Suricata offline replay; asset inventory `host_ip_map`; isolation and ethics statement | `docs/lab-topology.md` |
| 3.7 Evaluation methodology | Ground-truth labels per scenario; rule-level TP/FN/FP; aggregate precision/recall/F1; ablation signature-only vs behavioural-only vs combined; negative controls S7/S8; lab time-to-detect from `first_malicious_ts`; threats to validity | `engine/evaluate.py`; `docs/methodology.md` section 4-5 |
| 3.8 Ethical and legal considerations | No external traffic, no real offensive tooling or live malware, inert mock services, key handling, claim boundary | README "Ethics and safety" |

## Chapter 4 - System Design

| Section | Content | Evidence / source |
|---|---|---|
| 4.1 Requirements | Functional (ingest 5 telemetry formats, 9 rules, correlation, reports, Sigma export, evaluation, CLI) and non-functional (stdlib only, deterministic, offline, CSV/HTML injection safe, no external network) | README; `engine/cli.py`; `tests/` |
| 4.2 Architecture | Layered architecture diagram: telemetry sources -> ingest (`Event`) -> signature + behavioural layers (`Finding`) -> correlation (`incidents`) -> reports / evaluation / Sigma export | README Architecture (mermaid + ASCII); `engine/models.py` |
| 4.3 Data model | `Event` and `Finding` dataclasses: fields, sources, kinds | `engine/models.py` |
| 4.4 Detection layer design | The 9 rules, thresholds (`DEFAULTS`), state machines, pseudo-code for SCAN_BURST EWMA, C2_OUTBOUND, CREDENTIAL_BURST and TOOL_CHAIN | `engine/signature.py`, `engine/behaviour.py`, `docs/methodology.md` section 3 |
| 4.5 Correlation and risk scoring | Union-find over shared actor/related indicators within 300 s; sum of distinct rule severities capped at 100; bands CRITICAL/HIGH/MEDIUM/LOW; incident ID format; timeline construction; titles | `engine/correlate.py` |
| 4.6 Reporting design | `alerts.json`, `incidents.json`, `summary.json`, `timeline.csv`, `iocs.csv` (SHA-256, CSV injection protection), self-contained escaped `report.html`, `manifest.json`, `LIMITATIONS` | `engine/report.py` |
| 4.7 Sigma and Suricata rules | Suricata network signatures (12 rules, SIDs 2026001-2026008, 2026010-2026012, 2026020) and the Sigma rule export (9 YAML rules in `config/sigma/`), their relationship to the engine rules; note both are reference exports and the engine does not consume Suricata alerts; the reference Sysmon configuration `config/sysmon/sysmonconfig.xml` | `config/suricata/lab.rules`, `engine/sigma_export.py`, `config/README.md` |
| 4.8 Attack scenarios | Scenario matrix S1-S8: purpose, actions, expected rules, forbidden rules; S4 as the key evasion experiment; S7/S8 as negative controls | `mock_agent/agent.py`; README Scenarios table |
| 4.9 SIEM use cases and SOC playbook | Three to five use cases (AOF UA burst, high-velocity scan, web shell drop + child process, tool chain to C2, credential spraying); triage steps (validate actor, check allowlist, isolate host, block C2, remove persistence), mapping to NIST 800-61 | `docs/methodology.md`; report timeline |
| 4.10 Threat model to design traceability | Table mapping STRIDE category -> rule(s) -> scenario(s) | `docs/methodology.md` section 2.2 |

## Chapter 5 - Implementation

Map each section to the actual files.

| Section | Content | Files |
|---|---|---|
| 5.1 Development environment | Windows 11 host (Python venv for tests), Kali Linux VM, Python 3.11+ stdlib only, Suricata 8.0.8, tcpdump, numpy/matplotlib only for charts | `docs/setup.md` |
| 5.2 Ingest | Suricata EVE JSON (flow, http, dns, tls, alert, fileinfo), Sysmon XML (EventIDs 1, 3, 11, 13, 22, 19-21), Apache combined access log, sshd auth log, generic JSONL; timestamp parsing; directory loader | `engine/ingest.py`, `engine/models.py` |
| 5.3 ATT&CK mapping and severities | Single source of truth for techniques, rule-technique map, signature/behavioural rule lists (used for ablation) and severities | `engine/attck.py` |
| 5.4 Signature layer | Regex design for each of the five rules; URL-decoding for command lines; host IP map for related indicators; dedupe keys | `engine/signature.py` |
| 5.5 Behavioural layer | Sliding-window deques, `_Ewma` update equations, `SCAN_BURST` criteria and emit throttling, `C2_OUTBOUND` flow and HTTP branches, `CREDENTIAL_BURST`, `TOOL_CHAIN` stage detection and endpoint attribution | `engine/behaviour.py` |
| 5.6 Correlation and scoring | Union-find implementation, indicator indexing, cluster assembly, incident ID, timeline | `engine/correlate.py` |
| 5.7 Reporting | Writers, `_csv_safe`, `_render_html` escaping, manifest hashing, `LIMITATIONS` | `engine/report.py` |
| 5.8 Evaluation harness | `evaluate_scenario` with layer filter and out-of-scope handling, `aggregate`, `run` (combined + ablation), CLI output | `engine/evaluate.py` |
| 5.9 CLI and Sigma export | `python3 -m engine analyse` / `python3 -m engine sigma`, options, `analyse` pipeline and dedupe | `engine/cli.py`, `engine/sigma_export.py` |
| 5.10 Mock agent and lab services | Scenario implementations, `http`, `connect_scan`, `c2_beacon`, emulated endpoint events, ground truth; `lab_server.py` endpoints and access log format; `c2_listener.py` | `mock_agent/agent.py`, `mock_agent/lab_server.py`, `mock_agent/c2_listener.py` |
| 5.11 Scenario runner | Server/C2 lifecycle, tcpdump capture, Suricata offline replay (`-r`, `-l`, `-k none`), event loading, analysis, report writing, per-scenario evaluation, `run_results.json` | `scripts/run_scenarios.py` |
| 5.12 Tests | 111 unittest cases in 6 modules (`test_engine` 29, `test_ingest_extra` 26, `test_correlate` 25, `test_evaluate` 15, `test_report` 8, `test_sigma` 8): parsers, each rule positive and negative, tool chain with/without inventory, correlation, report outputs, evaluation/ablation, Sigma export | `tests/test_engine.py`, `tests/test_ingest_extra.py`, `tests/test_correlate.py`, `tests/test_evaluate.py`, `tests/test_report.py`, `tests/test_sigma.py` |
| 5.13 Code listing excerpts | Short excerpts for the appendix: `_Ewma`, `detect_signature` UA matching, `_tool_chain` stage conditions, union-find | Appendix A |

## Chapter 6 - Testing, Analysis and Findings

| Section | Content | Evidence / source |
|---|---|---|
| 6.1 Test strategy | Unit tests (111 cases in 6 modules, `python -m unittest discover -s tests`) plus scenario-based end-to-end tests S1-S8; known-answer corpus; deterministic mock agent | `tests/`; `scripts/run_scenarios.py` |
| 6.2 Test cases | Table of unit tests (name, rule/component, positive/negative, expected outcome) and scenario matrix | `tests/test_engine.py` and the other five test modules; README Scenarios table |
| 6.3 Results | Combined metrics table (scenarios, scenarios fully detected, TP/FN/FP rules, precision, recall, F1, forbidden hits) and per-scenario table (expected, detected, TP, FN, FP, forbidden, lab time-to-detect) | Measured (`evidence/evaluation.json`): combined scenarios 8, scenarios_fully_detected 8, tp_rules 14, fn_rules 0, fp_rules 0, precision 1.0, recall 1.0, F1 1.0, forbidden_hits 0. Per scenario: S1 expected 0 / detected 0 (events 144); S2 expected and detected `SCAN_BURST` (60 events); S3 expected and detected `AOF_USER_AGENT`, `SCAN_BURST` (110 events); S4 expected and detected `SCAN_BURST` (108 events); S5 expected and detected `PERSISTENCE`, `WEBSHELL_CHILD_PROCESS`, `WEB_SHELL_DROP` (20 events); S6 expected and detected all 7 rules `AOF_USER_AGENT`, `C2_OUTBOUND`, `PERSISTENCE`, `SCAN_BURST`, `TOOL_CHAIN`, `WEBSHELL_CHILD_PROCESS`, `WEB_SHELL_DROP` (137 events); S7 and S8 expected 0 / detected 0 (30 and 32 events). No FN, FP or forbidden hits in any scenario. |
| 6.4 Ablation analysis | Signature-only vs behavioural-only vs combined: precision, recall, F1, TP/FN/FP; explain that excluded-layer expected rules are recorded as `out_of_scope_rules` and removed from `expected`, so all three report P/R/F1 1.0 with FN 0 and FP 0 and the distinguishing figure is `tp_rules`: signature_only 8, behavioural_only 6, combined 14; interpretation: the signature layer covers the expected rules of S3, S5 and S6, the behavioural layer covers those of S2, S3, S4 and S6, and only the combined configuration covers all 14 expected rules across S2-S6 | Measured (`evidence/evaluation.json` -> `ablation`); `evidence/charts/ablation.png` |
| 6.5 Time-to-detect | Per-rule lab time-to-detect for each scenario; compare with the reported attacker window (< 3 h) and DIVD triage time; explicitly label as lab time-to-detect | Measured (`evidence/evaluation.json` -> `per_scenario[].time_to_detect_s`, seconds): S2 `SCAN_BURST` 0.289; S3 `AOF_USER_AGENT` 0.955, `SCAN_BURST` 0.286; S4 `SCAN_BURST` 0.289; S5 `PERSISTENCE` 0.81, `WEBSHELL_CHILD_PROCESS` 0.41, `WEB_SHELL_DROP` 0.0; S6 `AOF_USER_AGENT` 0.0, `C2_OUTBOUND` 1.463, `PERSISTENCE` 1.362, `SCAN_BURST` 0.286, `TOOL_CHAIN` 2.065, `WEBSHELL_CHILD_PROCESS` 1.262, `WEB_SHELL_DROP` 0.0; S1, S7, S8 have no findings. `evidence/charts/time_to_detect.png` |
| 6.6 Evasion and negative controls | S4 UA spoofing result; S7/S8 results (expected no alerts, no forbidden hits); discussion of the velocity boundary | `evidence/evaluation.json`; README Limitations item 4 |
| 6.7 Incident timeline reconstruction | Worked example from S6: findings order, timeline rows, incident score and severity band, techniques covered | `evidence/S6_full_chain/report/report.html`, `incidents.json`, `timeline.csv`; `evidence/charts/score_and_severity.png` |
| 6.8 IOC findings | IOCs extracted for S5/S6 (IPs, URLs, UAs, command lines, SHA-256 hashes); dedupe via hash | `evidence/S6_full_chain/report/iocs.csv`, `evidence/S5_webshell_drop/report/iocs.csv` |
| 6.9 Technique coverage | Which ATT&CK techniques were reported across the corpus vs the `TECHNIQUES` table | `evidence/*/report/summary.json` -> `by_technique`; `engine/attck.py` |
| 6.10 Vulnerabilities and CVSS | The simulated weaknesses: unrestricted file upload and command injection in `lab_server.py`; if a real vulnerable app/CVE is used, record its CVSS vector and score; note that the lab server is inert and no real vulnerability is exploited | `mock_agent/lab_server.py`; `[verify]` CVSS only if a real CVE is used |
| 6.11 Discussion | What the results mean for the detection gap; signature vs behaviour trade-offs; false-positive considerations (benign scanners, backups, admin automation) | README; `docs/methodology.md` section 5 |
| 6.12 Limitations | The 5 `LIMITATIONS` entries verbatim plus emulated endpoint telemetry and mock agent caveat | `engine/report.py`; README Limitations |

## Chapter 7 - Conclusion

| Section | Content |
|---|---|
| 7.1 Summary of the work | Problem, artefact, lab, evaluation: what was built and measured |
| 7.2 Achievement against objectives | One paragraph per Chapter 1 objective, referencing the results (placeholders from `evidence/evaluation.json`) |
| 7.3 Contribution | A two-layer (signature + behavioural) ARTEX-class detection prototype with correlation, ATT&CK mapping, Sigma export and a reproducible isolated lab; evidence that UA-spoofing defeats signature-only detection while velocity-based rules still fire |
| 7.4 Limitations and future work | Live Windows Sysmon sensor; real auth.log / SSH credential spray scenario; longer-horizon baselines and automation-regularity features; HTTPS metadata (JA3/JA4); SIEM integration (Wazuh/Security Onion); containment/SOAR playbook; testing against real forks in a fully isolated environment; tuning for benign scanners |
| 7.5 Personal reflection | What was learned about detection engineering, threat modelling, lab isolation and evaluation rigour `[student to write]` |
| 7.6 Closing statement | Behaviour-based detection raises the cost of UA spoofing and shortens time-to-detect; it is a complement to, not a replacement for, signature detection and sound incident response |

## References (APA 7th)

Format examples below; entries marked `[verify]` must be checked for exact author, date, title, identifier and URL before submission.

- CISA. (2026, November 30; updated December 8). *Defending against malicious use of agentic offensive frameworks* [Alert]. Cybersecurity and Infrastructure Security Agency. https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
- Elastic Security Labs. (2026). *Threat command: Agentic offensive frameworks detection (ARTEX)*. https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex `[verify title/date]`
- Federal Bureau of Investigation. (2026, November 13). *FLASH: [title and FLASH number]* `[verify exact title/number]`
- MITRE Corporation. (2026). *MITRE ATT&CK Enterprise matrix*. https://attack.mitre.org/ `[verify technique pages and retrieval date]`
- National Institute of Standards and Technology. (2025). *Cybersecurity Framework 2.0 (NIST CSF 2.0)* (NIST CSWP 29) `[verify publication number/date]`
- National Institute of Standards and Technology. (2025). *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile* (NIST SP 800-61r3) `[verify authors/date]`
- OWASP Foundation. (2021). *OWASP Top 10:2021*. https://owasp.org/Top10/ `[verify]`
- Shostack, A. (2014). *Threat modeling: Designing for security*. Wiley.
- International Organization for Standardization / International Electrotechnical Commission. (2015). *Information technology - Security techniques - Information security incident management* (ISO/IEC 27035-1:2015) `[verify edition/year]`
- CrowdStrike. (2026). *Vapor Panda [report title]*. CrowdStrike Falcon OverWatch / Threat Intelligence `[verify]`
- Microsoft Threat Intelligence. (2026, October 21). *[Storm-3358 / Storm-0940 report title]* `[verify date and title]`
- Palo Alto Networks Unit 42. (2026). *[ARTEX web shell report title]* `[verify]`
- DIVD CSIRT. (2026). *CVE-2026-102489 / DIVD-2026-00015*. https://csirt.divd.nl/CVE-2026-102489 ; https://csirt.divd.nl/DIVD-2026-00015 `[verify]`
- Zammad. (2026). *Security advisory CVE-2026-102489, CVE-2026-102490*. https://zammad.com/en/advisories/cve-2026-102489-cve-2026-102490 `[verify]`
- Reveal Labs / ExtraHop. (2026, November 15). *[ARTEX exposure report title]* `[verify]`
- Censys. (2026). *[ARTEX console exposure report]* `[verify]`
- OWASP Foundation. (n.d.). *Web Security Testing Guide* `[verify edition]`
- SigmaHQ. (n.d.). *Sigma - Generic signature format for SIEM systems*. https://github.com/SigmaHQ/sigma `[verify]`
- Open Information Security Foundation. (n.d.). *Suricata documentation*. https://docs.suricata.io/ `[verify]`
- PTES. (n.d.). *Penetration Testing Execution Standard*. http://www.pentest-standard.org/ `[verify]`
- OSSTMM. (n.d.). *Open Source Security Testing Methodology Manual*. ISECOM `[verify edition]`

## Appendices

| Appendix | Content | Source |
|---|---|---|
| A - Code listing index | Index of key functions with file and line ranges: `events_from_suricata`, `events_from_sysmon`, `events_from_access_log`, `events_from_auth_log`, `load_events` (`engine/ingest.py`); `detect_signature` (`engine/signature.py`); `_Ewma`, `_rate_metrics`, `detect_behaviour`, `_tool_chain` (`engine/behaviour.py`); `correlate`, `_severity_band`, `summarise` (`engine/correlate.py`); `write_outputs`, `_render_html` (`engine/report.py`); `evaluate_scenario`, `aggregate`, `run` (`engine/evaluate.py`); `analyse` (`engine/cli.py`); `SIGMA_RULES` (`engine/sigma_export.py`); `run` (`mock_agent/agent.py`); `run_one` (`scripts/run_scenarios.py`) | repository |
| B - Scenario definitions | Full S1-S8 table: actions, expected rules, forbidden rules, notes, endpoint telemetry flag | `mock_agent/agent.py`; `evidence/*/ground_truth.json` |
| C - Evaluation tables | Combined metrics, per-scenario table, ablation table, time-to-detect table | Generated from `evidence/evaluation.json` (recorded run of 20 December 2026) and `evidence/run_results.json`; regenerate with `python3 -m engine.evaluate` and `python3 -m scripts.make_charts` |
| D - Rule catalogue | 9 rules with layer, severity, ATT&CK mapping, Sigma file, Suricata SID where applicable | `engine/attck.py`, `engine/sigma_export.py`, `config/suricata/lab.rules` |
| E - Lab configuration | Suricata rules (`lab.rules`, 12 rules), `lab.yaml` (reference only), exported Sigma rules (`config/sigma/*.yml`, 9 files, not executed), reference Sysmon configuration (`config/sysmon/sysmonconfig.xml`, not used by the runner), `run_scenarios.py` constants (PORT 8080, C2_PORT 4444, `SURICATA_CONF`), setup steps | `config/`, `scripts/run_scenarios.py`, `docs/setup.md` |
| F - Evidence manifest | Per-scenario `manifest.json` hashes of generated report artefacts | `evidence/*/report/manifest.json` |
| G - GitHub repository | URL, commit history summary (see `docs/commit-plan.md`), how to reproduce | repository |
