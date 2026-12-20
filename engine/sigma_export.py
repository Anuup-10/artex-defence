"""Sigma rule export for the behavioural and signature detections."""
from __future__ import annotations

from pathlib import Path

SIGMA_RULES: dict[str, str] = {
    "aof_user_agent.yml": """title: Potential Agentic Offensive Framework User Agent
id: 9cfa957f-0e4b-5ffa-900c-34d7c7ed7652
status: experimental
description: Detects User-Agent strings published for ARTEX and related agentic offensive frameworks.
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  category: webserver
  product: suricata
detection:
  selection_ua:
    http.http_user_agent|lowercase|contains:
      - 'artex-agent'
      - 'artex-judge-'
      - 'artex-enrich/'
      - 'norma/0.4'
      - 'antifox-enrich/'
      - 'scopeweaver'
      - 'cyberstrikeai-webshell/'
      - 'hexstrike-http-framework/'
      - 'hexstrike-browseragent/'
  condition: selection_ua
falsepositives:
  - Authorised penetration testing windows (exclude the source, not the UA string)
level: medium
tags:
  - attack.reconnaissance
  - attack.t1595.002
""",
    "web_shell_drop.yml": """title: Web Shell Drop via certutil -decode or Base64 Pipe
id: 6bb8bbf8-8aa4-5b6f-acda-9ca7e8e4070f
status: experimental
description: Command line decodes a payload into a web-accessible directory (ARTEX/Unit 42 pattern).
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  category: process_creation
  product: windows
detection:
  selection_certutil:
    CommandLine|contains|all:
      - 'certutil'
      - '-decode'
  selection_base64:
    CommandLine|contains:
      - 'base64 -d'
      - 'base64 --decode'
  selection_webroot:
    CommandLine|contains:
      - '/var/www'
      - 'wwwroot'
      - 'uploads'
  condition: selection_certutil or (selection_base64 and selection_webroot)
falsepositives:
  - Legitimate deployment scripts
level: high
tags:
  - attack.persistence
  - attack.t1505.003
  - attack.defense_evasion
  - attack.t1140
""",
    "webshell_child_process.yml": """title: Web Server Process Spawning Shell or Certutil
id: a43cd67c-f6a6-5d17-aca6-dfb0d4d88774
status: experimental
description: Apache/nginx/w3wp/php-cgi spawning cmd, powershell, sh, certutil or curl (web shell execution).
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\\w3wp.exe'
      - '\\php-cgi.exe'
      - '\\httpd.exe'
      - '\\nginx.exe'
      - '\\java.exe'
  selection_child:
    Image|endswith:
      - '\\cmd.exe'
      - '\\powershell.exe'
      - '\\certutil.exe'
      - '\\curl.exe'
      - '\\bitsadmin.exe'
      - '\\mshta.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Legitimate application maintenance scripts
level: high
tags:
  - attack.persistence
  - attack.t1505.003
  - attack.execution
  - attack.t1059
""",
    "encoded_powershell.yml": """title: Encoded PowerShell Execution
id: 7ac5cdb1-39ee-5c43-8524-a4ded3daea94
status: experimental
description: PowerShell invoked with an encoded command or FromBase64String.
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  category: process_creation
  product: windows
detection:
  selection_enc:
    CommandLine|contains:
      - '-encodedcommand'
      - ' -enc '
      - ' -e '
      - 'FromBase64String'
  selection_image:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
  condition: selection_image and selection_enc
falsepositives:
  - Software installers and management scripts that use encoded commands
level: medium
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense_evasion
  - attack.t1140
""",
    "persistence_run_key.yml": """title: Persistence via Run Key, Service, Cron or Systemd Unit
id: 63f1c6b8-59e6-5517-af03-896005e64c7e
status: experimental
description: Registry Run key or service creation (Windows), crontab or systemd unit pointing to user-writable paths (Linux).
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  category: registry_set
  product: windows
detection:
  selection_run:
    TargetObject|contains: '\\CurrentVersion\\Run'
  selection_service:
    CommandLine|contains|all:
      - 'sc'
      - 'create'
  condition: selection_run or selection_service
falsepositives:
  - Legitimate software installers
level: medium
tags:
  - attack.persistence
  - attack.t1547.001
  - attack.t1543.003
""",
    "scan_burst.yml": """title: High-Velocity Network Scan Burst
id: a693756f-3627-5cc5-8c7c-130814e558bf
status: experimental
description: One source contacts many ports/hosts in a short window, or SYN-only bursts consistent with automated recon.
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  category: firewall
detection:
  timeframe: 60s
  selection:
    action: allow
  condition: selection | count(dest_port) by src_ip > 15
falsepositives:
  - Vulnerability scanners and inventory tools (allowlist the authorised scanner source)
level: medium
tags:
  - attack.discovery
  - attack.t1046
  - attack.reconnaissance
  - attack.t1595.002
""",
    "tool_chain.yml": """title: Agentic Tool-Chain Sequence Recon to Exploit to Exec to C2
id: c7e9c909-c530-5a8d-a58d-2ba0c7cbe73a
status: experimental
description: One actor moves through recon, exploit and execution stages inside a short window (machine-speed intrusion).
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  product: suricata
  service: eve
detection:
  recon:
    event_type: flow
  exploit:
    event_type: http
    http.status:
      - 200
      - 201
      - 302
  exec:
    event_type: ssh
  condition: recon and exploit and exec within 5m
falsepositives:
  - Authorised penetration tests
level: high
tags:
  - attack.reconnaissance
  - attack.t1595.002
  - attack.initial_access
  - attack.t1190
""",
    "c2_outbound.yml": """title: Short Outbound Flow to Non-Standard Port
id: 9c667f98-33d9-590e-bd30-47a42d58da77
status: experimental
description: Low-volume outbound flow to a non-standard port consistent with a reverse shell or agent callback.
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  product: suricata
  service: eve
detection:
  selection:
    event_type: flow
    dest_port:
      - 4444
      - 4445
      - 1337
      - 31337
      - 8081
      - 9001
      - 5555
  condition: selection
falsepositives:
  - Legitimate services on non-standard ports (inventory and allowlist)
level: high
tags:
  - attack.command_and_control
  - attack.t1071.001
  - attack.t1571
""",
    "credential_burst.yml": """title: Credential Spraying Burst
id: ae9510be-e830-5147-9126-ec70f53ce878
status: experimental
description: Many failed logons from one source across several users in a short window.
author: ARTEX Behavioural IDS (FYP)
date: 2026/12/20
logsource:
  product: linux
  service: auth
detection:
  selection:
    message|contains: 'Failed password'
  timeframe: 60s
  condition: selection | count() by src_ip > 10
falsepositives:
  - Misconfigured services with expired credentials
level: high
tags:
  - attack.credential_access
  - attack.t1110.003
""",
}


def export_sigma(out_dir: str | Path) -> list[str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    names = []
    for name, content in SIGMA_RULES.items():
        (out / name).write_text(content, encoding="utf-8")
        names.append(name)
    return names
