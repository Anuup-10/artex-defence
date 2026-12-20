# Sysmon configuration (reference, Windows 11 guest)

`sysmonconfig.xml` is a minimal Sysmon 15+ configuration (`schemaversion="4.90"`)
for the **optional** Windows 11 VMware guest. The main lab run does not use it:
on the Kali host the endpoint telemetry (`evidence/<scenario>/raw/endpoint.jsonl`)
is emulated JSON-lines in the Sysmon event shape (see `mock_agent/agent.py`,
`_ep_event`), and `engine/ingest.py` loads `*.jsonl` through
`events_from_jsonl`. The XML parser in `engine/ingest.py`
(`events_from_sysmon`) handles real Sysmon XML exports (`sysmon*.xml`) written
with this configuration, so the same engine rules can be exercised against a
real Windows endpoint.

## Installing in the Windows guest

Copy `sysmonconfig.xml` into the guest, open an elevated (Administrator) prompt,
and run from the folder containing `sysmon64.exe` (Sysmon 15+):

```powershell
sysmon64.exe -accepteula -i sysmonconfig.xml
```

To update an existing installation after editing the config:

```powershell
sysmon64.exe -c sysmonconfig.xml
```

To check the installed configuration or uninstall:

```powershell
sysmon64.exe -c
sysmon64.exe -u
```

Export events for the engine (for example to `sysmon-events.xml`) with
`wevtutil qe Microsoft-Windows-Sysmon/Operational /q:"*[System[(EventID=1 or EventID=3 or EventID=11 or EventID=13 or EventID=19 or EventID=20 or EventID=21 or EventID=22)]]" /f:xml /c:5000 > sysmon-events.xml`
and place the file in the telemetry directory the engine analyses
(`python -m engine analyse --input <dir> --output <dir>`); the loader
recognises files named `sysmon*.xml`.

## Event IDs the engine parses

`engine/ingest.py` `events_from_sysmon` maps only these Sysmon EventIDs:

| EventID | Sysmon event | Engine `kind` | Fields used |
|---|---|---|---|
| 1 | ProcessCreate | `process` | `Image`, `CommandLine`, `ParentImage`, `User`, `ProcessId`, `ParentProcessId`, `ParentCommandLine` |
| 3 | NetworkConnect | `netconnect` | `Image`, `DestinationIp`, `DestinationPort`, `Protocol`, `User`, `Initiated` |
| 11 | FileCreate | `filecreate` | `Image`, `TargetFilename`, `User` |
| 13 | RegistryEvent (value set) | `registry` | `Image`, `TargetObject`, `Details`, `User` |
| 19 / 20 / 21 | WmiEvent (filter / consumer / binding) | `other` | `EventType` / `PipeName` / `Consumer` (generic) |
| 22 | DnsQuery | `dns` | `Image`, `QueryName`, `QueryResults`, `User` |

All other Sysmon EventIDs are ignored by the parser.

## What the config captures

- **EventID 1 (ProcessCreate)** - all process creation, no exclusions.
- **EventID 3 (NetworkConnect)** - all network connections, no exclusions.
- **EventID 11 (FileCreate)** - only files created under `C:\inetpub\wwwroot\`,
  `\AppData\Local\Temp\`, `\Windows\Temp\` and the per-user / all-user Startup
  folders (`\Start Menu\Programs\Startup\`). This is the Windows counterpart of
  the `/var/www` web-root and `/etc/systemd/system`, `/etc/cron*` persistence
  paths checked in `engine/signature.py`.
- **EventID 13 (RegistryEvent, value set)** - only `TargetObject` containing
  `\CurrentVersion\Run`, `\CurrentVersion\RunOnce` or
  `\CurrentVersion\Policies\Explorer\Run`. `engine/signature.py` flags Run key
  writes (`\CurrentVersion\Run(Once)?\`).
- **EventID 19/20/21 (WmiEvent)** - all WMI event filter/consumer/binding events.
- **EventID 22 (DnsQuery)** - all DNS queries.

In Sysmon configuration XML, EventID 13 is configured with the `<RegistryEvent>`
element (EventIDs 12/13/14 share it) and EventIDs 19/20/21 with the `<WmiEvent>`
element; there are no `<RegistrySet>` or per-ID WMI elements. Empty
`onmatch="exclude"` groups are used where every event of that type should be
logged.
