"""ARTEX behavioural detection engine (stdlib only).

Layers:
  signature  - known AOF User-Agents, web-shell drops, persistence, encoded PowerShell
  velocity   - sliding-window connection / unique-port / host / SYN bursts with EWMA baseline z-score
  sequence   - per-actor tool-chain state machine (recon -> exploit -> exec -> C2)
  correlate  - clusters findings into incidents, scores risk, maps MITRE ATT&CK
  report     - alerts.json, incidents.json, report.html, timeline.csv, iocs.csv, manifest
"""

__version__ = "0.1.0"
