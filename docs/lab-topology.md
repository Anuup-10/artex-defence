# Lab Topology

The lab is a self-contained, offline environment built on a Windows 11 host running VMware Workstation. All scenario traffic is generated on and captured from the Kali VM's loopback interface; nothing leaves the VM. The scenario runner also supports a native Windows 11 setup (Suricata for Windows + Wireshark/Npcap, see [setup.md](setup.md)), where the same loopback traffic is captured on the Npcap loopback adapter.

## 1. Host and network

```
+-----------------------------------------------------------------------------+
| Windows 11 host                                                             |
|   - VMware Workstation                                                      |
|   - artex_defence/ repository (edited on host, synced to VM with scp/rsync) |
|   - lab-only SSH private key (kept outside the repository, ignored by git)  |
|                                                                             |
|   VMnet8 NAT network: 192.168.80.0/24                                       |
|                                                                             |
|   +---------------------------------------------------------------------+   |
|   | Kali Linux VM  (user: kali)                                         |   |
|   |   eth0: 192.168.80.128  (NAT, outbound not required for scenarios)  |   |
|   |   repository root  (checkout of the repository)                     |   |
|   |                                                                     |   |
|   |   loopback interface lo (127.0.0.1)  <-- all scenario traffic here  |   |
|   |     127.0.0.1:8080   mock_agent/lab_server.py (deliberately vuln.)  |   |
|   |     127.0.0.1:4444   mock_agent/c2_listener.py / in-process C2 stub |   |
|   |     127.0.0.1:*      mock_agent/agent.py connect scans & HTTP       |   |
|   |                                                                     |   |
|   |   sensors:                                                          |   |
|   |     sudo -n tcpdump -i lo -w raw/capture.pcap -s 0 -U tcp           |   |
|   |     sudo -n suricata -c /etc/suricata/suricata.yaml \               |   |
|   |          -S config/suricata/lab.rules -r raw/capture.pcap \         |   |
|   |          -l raw -k none          (offline replay -> raw/eve.json)   |   |
|   |     mock server access log      -> raw/access.log                   |   |
|   |     C2 listener log             -> raw/c2.log                       |   |
|   |     emulated endpoint JSONL     -> raw/endpoint.jsonl               |   |
|   +---------------------------------------------------------------------+   |
+-----------------------------------------------------------------------------+
```

| Item | Value |
|---|---|
| Host OS | Windows 11 Pro |
| Hypervisor | VMware Workstation (VMnet8 NAT) |
| Lab subnet | 192.168.80.0/24 (VMnet8) |
| Kali VM address | 192.168.80.128 (user `kali`, lab-only SSH key `kali_lab` kept outside the repository) |
| Scenario traffic | loopback only: `127.0.0.1` (source and destination) |
| Mock web server | `127.0.0.1:8080` (`mock_agent/lab_server.py`) |
| C2 listener | `127.0.0.1:4444`: the runner starts an in-process listener bound to `127.0.0.1:4444`; the standalone `mock_agent/c2_listener.py` stub also binds `127.0.0.1:4444` by default (`--host` overrides) |
| Sensor tooling | tcpdump (capture), Suricata 8.0.8 (offline pcap replay with `config/suricata/lab.rules`); native Windows 11 uses Wireshark `dumpcap.exe` + Suricata for Windows |
| Engine | Python 3.11+, standard library only |

## 2. Asset inventory

The engine attributes endpoint (Sysmon-shaped) stages to the network actor through an asset-inventory map, `host_ip_map` (hostname -> IP):

| Hostname | IP | Role in the lab |
|---|---|---|
| `kali-lab` | `127.0.0.1` | The Kali VM's loopback. Both the mock agent's traffic and the emulated endpoint events are attributed to this host, so the behavioural `TOOL_CHAIN` state machine merges network stages (RECON, EXPLOIT) with endpoint stages (EXEC, C2) into one actor. |

The default map lives in `engine/behaviour.py` (`DEFAULTS["host_ip_map"] = {"kali-lab": "127.0.0.1"}`) and can be overridden in the `--config` JSON passed to `python3 -m engine analyse` (key `host_ip_map`). If a hostname is not in the map, its endpoint events are judged as a separate actor and cannot form a cross-source chain with the network stages (see `tests/test_engine.py`, `test_tool_chain_endpoint_merged_via_inventory`).

## 3. Data flow

```
 run_scenarios.run_one(scenario, evidence_root)
 |
 | 1. start LabServer(127.0.0.1:8080)  -> access log  evidence/<sc>/raw/access.log
 | 2. start C2Listener(127.0.0.1:4444) -> c2 log      evidence/<sc>/raw/c2.log
 | 3. start `sudo -n tcpdump -i lo -w evidence/<sc>/raw/capture.pcap -s 0 -U tcp`
 | 4. mock_agent.agent.run(scenario, "127.0.0.1", 8080, sc_dir, 4444, endpoint_log)
 |       -> traffic on lo
 |       -> evidence/<sc>/raw/endpoint.jsonl  (S5, S6 only; emulated Sysmon-shape JSONL)
 |       -> evidence/<sc>/ground_truth.json   (expected_rules, forbidden_rules, first_malicious_ts)
 | 5. stop tcpdump, servers
 | 6. `sudo -n suricata -c /etc/suricata/suricata.yaml -S config/suricata/lab.rules \
 |        -r raw/capture.pcap -l raw -k none`  -> raw/eve.json (+ raw/suricata.log)
 | 7. engine.ingest.load_events(raw) -> list[Event]
 | 8. engine.cli.analyse(events) -> findings, incidents
 | 9. engine.report.write_outputs(evidence/<sc>/report, findings, incidents, events, meta)
 |       -> alerts.json, incidents.json, summary.json, timeline.csv, iocs.csv,
 |          report.html, manifest.json
 | 10. engine.evaluate.evaluate_scenario(sc_dir) -> per-scenario result in run_results.json
 |
 `-> after all scenarios:
       python3 -m engine.evaluate --evidence evidence --out evidence/evaluation.json
         -> combined + ablation (signature_only, behavioural_only, combined)
       python3 -m scripts.make_charts
         -> evidence/charts/*.png
```

Suricata is run **offline** against the completed pcap rather than live on the interface. This is deterministic and avoids waiting for Suricata's flow timeouts (closed TCP flows would otherwise only be emitted after `flow-timeouts.tcp.closed`). The replay uses `-k none` so checksum offload on the loopback device does not drop packets. On Linux the runner uses `tcpdump -i lo` + `sudo -n suricata`; on native Windows 11 it uses `dumpcap.exe` on the Npcap loopback adapter + `suricata.exe` (see [setup.md](setup.md)).

## 4. Telemetry sources and parsers

`engine/ingest.py` (`load_events`) walks a directory (or a single file) and selects a parser by file name:

| Telemetry source | File in `evidence/<scenario>/raw/` | Recognised name pattern | Parser in `engine/ingest.py` | Normalised `Event.source` / `kind` |
|---|---|---|---|---|
| Suricata EVE JSON (offline pcap replay: flows, HTTP, DNS, TLS, alerts, fileinfo) | `eve.json` | `eve*.json` | `events_from_suricata` | `suricata` / `flow`, `http`, `dns`, `tls`, `alert`, `fileinfo` |
| Mock web server access log (Apache combined format) | `access.log` | `access*.log`, `access*.log.1` | `events_from_access_log` | `web` / `access` |
| Linux auth log (sshd failed/accepted logons) | `auth.log` (supported by the parser; not produced by the current runner) | `auth.log*` | `events_from_auth_log` | `auth` / `logon` |
| Emulated endpoint telemetry in Sysmon shape (JSON lines, scenarios S5 and S6) | `endpoint.jsonl` | `*.jsonl` | `events_from_jsonl` | `sysmon` / `process`, `filecreate`, `netconnect` (as emitted by the mock agent) |
| Sysmon XML export (EventIDs 1, 3, 11, 13, 22, 19-21) | `sysmon*.xml` (supported by the parser; not produced by the current runner; a reference Sysmon 15+ configuration is in `config/sysmon/sysmonconfig.xml`) | `sysmon*.xml` | `events_from_sysmon` | `sysmon` / `process`, `netconnect`, `filecreate`, `registry`, `dns`, `other` |
| C2 listener log | `c2.log` | not ingested by `load_events` | - | - (used as a human-readable record that the beacon arrived) |
| Suricata stderr/stdout log | `suricata.log` | not ingested by `load_events` | - | - (diagnostics if `eve.json` is missing) |

Notes:

- `load_events` sorts the combined events by `(ts, source, kind, src_ip, dest_ip)`.
- Unparseable lines (bad JSON, non-matching log lines) are skipped silently; unknown file names are ignored.
- The access log is parsed from `events_from_access_log`; Suricata also produces `http` events for the same requests. The engine deduplicates identical findings by `(rule, key)` in `engine/cli.py`, so the same User-Agent seen in both sources produces one finding.

## 5. Scenario traffic summary

| Scenario | Loopback traffic generated | Endpoint JSONL |
|---|---|---|
| S1_benign | 36 HTTP requests (3 per iteration x 12) with a Chrome UA | no |
| S2_plain_scan | 60 TCP connect attempts (ports 1-60), ~20 ms apart | no |
| S3_artex_ua_scan | 60 connect attempts + 6 requests with `artex-agent/0.9` + 4 with `artex-enrich/1.0` | no |
| S4_spoofed_ua | 60 connect attempts + 12 requests with a Chrome UA | no |
| S5_webshell_drop | 2 POST uploads (`.php`, `.jsp`) + 1 access to `/uploads/shell.php?cmd=id` | yes (3 events: `certutil -decode` child of `apache2`, `sh -c id` child of `apache2`, systemd unit file create) |
| S6_full_chain | 42 connect attempts + 12 error-heavy `.php` requests + 2 `/vuln/exec` + upload + access + 3 C2 beacons to port 4444 | yes (3 events: `bash -c curl` child of `apache2`, `/etc/cron.d/artex_persist` file create, `curl` netconnect to 127.0.0.1:4444) |
| S7_low_and_slow | 30 connect attempts, one every 5 s | no |
| S8_rate_limited | 8 HTTP requests with a Chrome UA, one every 4 s | no |

## 6. Isolation and ethics statement

- **No external traffic.** All scenario traffic is between processes on the Kali VM's loopback interface (`127.0.0.1`). The mock agent's `--target` defaults to `127.0.0.1` and the runner always passes `127.0.0.1`; the mock agent contacts only `--target` (and the C2 port on the same target). `--target` is validated in code: it must be a loopback or private (RFC 1918) IP literal, so hostnames and public addresses are rejected before any connection is made.
- **Private network only.** The Kali VM sits on VMware VMnet8 NAT (192.168.80.0/24). SSH from the host is over this private subnet using the dedicated lab key; no port forwarding to the internet is configured.
- **No real offensive tooling or malware.** The mock agent is pure Python (sockets, `urllib`) that replays documented TTPs. The "vulnerable" server is inert: `/vuln/exec` echoes the `cmd` parameter and never executes it; `/vuln/upload` writes the body under `mock_agent/_uploads/` and the file is never executed.
- **C2 listener is a stub.** It accepts TCP connections, logs the payload and replies `OK`; it sends no commands. The runner's in-process listener binds `127.0.0.1:4444`; the standalone `mock_agent/c2_listener.py` binds `127.0.0.1:4444` by default (`--host` overrides).
- **Snapshots.** Take a VMware snapshot of the Kali VM before changing packages or Suricata configuration, and revert if needed.
- **Secrets.** The lab SSH private key (`kali_lab`) is kept on the lab host, outside the repository, and is excluded from version control by `.gitignore`.
