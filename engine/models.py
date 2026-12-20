"""Core data types for the ARTEX behavioural detection engine."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Event:
    """Normalised telemetry record from any source."""

    ts: float
    source: str          # suricata | web | sysmon | auth
    kind: str            # flow | http | dns | tls | alert | fileinfo | access | process | filecreate | registry | netconnect | logon
    src_ip: str = ""
    dest_ip: str = ""
    src_port: int = 0
    dest_port: int = 0
    proto: str = ""
    app_proto: str = ""
    ua: str = ""
    host: str = ""       # HTTP host / DNS name / SNI
    url: str = ""
    method: str = ""
    status: int = 0
    bytes_tx: int = 0
    bytes_rx: int = 0
    pkts_tx: int = 0
    pkts_rx: int = 0
    syn_only: bool = False
    flow_id: int = 0
    hostname: str = ""   # Sysmon Computer name
    image: str = ""
    cmdline: str = ""
    parent: str = ""
    user: str = ""
    target: str = ""
    details: str = ""
    service: str = ""
    success: bool = False
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """One detection result from a rule."""

    rule: str
    ts: float
    severity: int
    actor: str
    summary: str
    techniques: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    layer: str = ""            # signature | behavioural
    key: str = ""              # dedupe key within a rule
    related: list[str] = field(default_factory=list)  # related hosts / IPs

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
