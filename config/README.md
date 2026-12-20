# ARTEX lab configuration index

This folder contains the detection-content and sensor configuration artifacts
for the ARTEX behavioural IDS lab. Each subfolder has its own README with the
details.

| Folder | What it is | Used by the lab runner? |
|---|---|---|
| `suricata/` | Suricata network sensor rule file (`lab.rules`) and a reference `lab.yaml` | `lab.rules` yes; `lab.yaml` reference only |
| `sigma/` | Nine Sigma YAML rules exported from `engine/sigma_export.py` | No - reference / portable exports |
| `sysmon/` | Sysmon 15+ reference configuration (`sysmonconfig.xml`) for the optional Windows 11 guest | No - reference only |

## `suricata/`

Contains the Suricata rule file `lab.rules` (12 rules: eight AOF User-Agent
rules, three web-shell upload/access rules and one C2 callback rule) and a
minimal self-contained reference configuration `lab.yaml` (HOME_NET variables,
`rule-files: [lab.rules]`, and an `eve-log` block with `alert`, `http`, `dns`,
`tls` and `flow`). In the lab, `scripts/run_scenarios.py` replays the captured
loopback pcap offline through Suricata using the Kali default
`/etc/suricata/suricata.yaml` with `-S config/suricata/lab.rules`, so
`lab.rules` is executed by the runner while `lab.yaml` is reference-only
documentation. See `suricata/README.md` for the SID table and the one metadata
fix applied to SID 2026007.

## `sigma/`

Contains nine Sigma YAML rules (`aof_user_agent.yml`, `web_shell_drop.yml`,
`webshell_child_process.yml`, `encoded_powershell.yml`,
`persistence_run_key.yml`, `scan_burst.yml`, `tool_chain.yml`,
`c2_outbound.yml`, `credential_burst.yml`) exported with
`python -m engine sigma --output config/sigma`. They restate the same
signature and behavioural detection logic in portable Sigma form for SIEMs
(Splunk, Elastic, Microsoft Sentinel) and are **exported, not executed in the
lab** - nothing in the runner or engine loads them. The YAML files are kept
exactly as exported; see `sigma/README.md` for the rule index and export
caveats.

## `sysmon/`

Contains `sysmonconfig.xml`, a Sysmon 15+ (`schemaversion="4.90"`) lab
reference configuration covering the EventIDs the engine parses: 1
(ProcessCreate), 3 (NetworkConnect), 11 (FileCreate for web root / temp /
Startup), 13 (RegistryEvent for Run keys), 19/20/21 (WmiEvent) and 22
(DnsQuery). It is intended for the optional Windows 11 VMware guest and is
**reference-only**: the lab's endpoint telemetry in
`evidence/<scenario>/raw/endpoint.jsonl` is emulated JSON-lines in the Sysmon
event shape, while `engine/ingest.py` `events_from_sysmon` can parse real
Sysmon XML exports produced with this configuration. See `sysmon/README.md`
for installation instructions and the parsed EventID table.
