# Suricata configuration (lab)

This folder holds the network sensor rules and a reference configuration for
the ARTEX lab.

## `lab.rules` (executed by the runner)

`config/suricata/lab.rules` is the Suricata rule file used by
`scripts/run_scenarios.py`. The runner does **not** use `lab.yaml`; it runs the
Kali distro default config and loads this rule file explicitly, replaying the
captured loopback pcap offline:

```powershell
sudo -n suricata -c /etc/suricata/suricata.yaml -S config/suricata/lab.rules -r <raw>/capture.pcap -l <raw> -k none
```

The rules are the network signature layer for the loopback lab sensor and
complement the Python engine (`engine/signature.py`, `engine/behaviour.py`).
SIDs and what they cover:

| SID | Message | ATT&CK metadata | Covers |
|---|---|---|---|
| 2026001 | AOF User-Agent ARTEX agent | T1595.002 | `artex-agent` UA (S3, S6) |
| 2026002 | AOF User-Agent ARTEX judge | T1595.002 | `artex-judge-` UA |
| 2026003 | AOF User-Agent ARTEX enrich | T1595.002 | `artex-enrich/` UA (S3) |
| 2026004 | AOF User-Agent norma/0.4 | T1595.002 | `norma/0.4` UA |
| 2026005 | AOF User-Agent AntiFox enrich | T1595.002 | `antifox-enrich/` UA |
| 2026006 | AOF User-Agent ScopeWeaver | T1595.002 | `scopeweaver` UA |
| 2026007 | AOF User-Agent CyberStrikeAI WebShell | T1595.002 | `cyberstrikeai-webshell/` UA |
| 2026008 | AOF User-Agent HexStrike | T1595.002 | `hexstrike-` UA |
| 2026010 | LAB Web shell upload attempt (script extension on upload endpoint) | T1505.003 | POST + `upload` + `.php` in URI (S5, S6) |
| 2026011 | LAB Web shell upload attempt (JSP on upload endpoint) | T1505.003 | POST + `upload` + `.jsp` in URI (S5) |
| 2026012 | LAB Web shell command parameter access | T1505.003 | `/uploads/` + `cmd=` in URI (S5, S6) |
| 2026020 | LAB Outbound TCP to port 4444 (C2 callback) | T1071.001 | TCP to 4444 with payload starting `id;` (S6) |

The AOF User-Agent rules mirror the `AOF_UA_PATTERNS` in
`engine/signature.py`; the upload rules mirror the POST-to-upload-endpoint check
in the same file; SID 2026020 matches the `id;hostname;uname -a` payload sent
by `mock_agent/agent.py` `c2_beacon`.

Note that the Python engine does not consume Suricata `alert` events in any
rule: `engine/ingest.py` parses `event_type: alert` into `kind="alert"`, but
`engine/signature.py` and `engine/behaviour.py` operate on the `flow`, `http`,
`dns`, `tls` and `fileinfo` records (the AOF User-Agent detection is
re-implemented on the `http` event). The Suricata alerts are still written to
`eve.json` as part of the raw evidence.

### Change made to `lab.rules`

- SID 2026007 (`lab.rules` line 10): `metadata` changed from
  `mitre_technique T1505.003` to `mitre_technique T1595.002` so it is consistent
  with the engine's mapping for `AOF_USER_AGENT` (`engine/attck.py`,
  `RULE_TECHNIQUES["AOF_USER_AGENT"] = ["T1595.002"]`) and with the other seven
  AOF User-Agent rules (all T1595.002). No other rule was added, removed or
  changed.

## `lab.yaml` (reference only)

`config/suricata/lab.yaml` is a self-contained minimal reference configuration
for Suricata: `HOME_NET`/`EXTERNAL_NET` variables for the lab ranges,
`rule-files: [lab.rules]`, and an `eve-log` output enabling the `alert`,
`http`, `dns`, `tls` and `flow` event types that `engine/ingest.py`
(`events_from_suricata`) parses. It is **not executed by the runner**: the
runner uses `/etc/suricata/suricata.yaml` + `-S config/suricata/lab.rules`
because the distro default config is guaranteed present on Kali and already
enables `eve.json`. The previous stub ended with
`%include suricata.yaml.default`, which is not a valid Suricata include
directive, and had no EVE output configuration; it has been replaced.

`scripts/run_scenarios.py` also expects Suricata to write `eve.json` into the
log directory (`-l <raw>`), which is what `eve-log` with
`filetype: regular` and `filename: eve.json` produces. The reference file was
validated to parse as YAML with PyYAML; it was not run through `suricata -T`.
