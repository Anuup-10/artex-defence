"""Ingest telemetry from Suricata EVE JSON, Sysmon XML, web access logs and auth logs."""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import Event

# --------------------------------------------------------------------------- helpers


def parse_ts(value: Any) -> float:
    """Accept epoch seconds (int/float/numeric string), ISO-8601 or Suricata '2026-12-20T10:00:01.123456+0000'."""
    if isinstance(value, (int, float)):
        return float(value)
    if not value:
        return 0.0
    s = str(value).strip()
    try:
        return float(s)
    except ValueError:
        pass
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    # +0000 -> +00:00
    m = re.search(r"([+-]\d{2})(\d{2})$", s)
    if m:
        s = s[: m.start()] + m.group(1) + ":" + m.group(2)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _int(v: Any, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


# --------------------------------------------------------------------------- Suricata EVE


def events_from_suricata(lines: Iterable[str]) -> list[Event]:
    out: list[Event] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        et = rec.get("event_type", "")
        # Suricata EVE JSON uses "timestamp"; accept "ts" as a fallback for hand-written samples.
        ts = parse_ts(rec.get("timestamp", rec.get("ts", 0)))
        base = dict(
            ts=ts,
            source="suricata",
            src_ip=rec.get("src_ip", "") or "",
            dest_ip=rec.get("dest_ip", "") or "",
            src_port=_int(rec.get("src_port")),
            dest_port=_int(rec.get("dest_port")),
            proto=rec.get("proto", "") or "",
            app_proto=rec.get("app_proto", "") or "",
            flow_id=_int(rec.get("flow_id")),
        )
        if et == "flow":
            fl = rec.get("flow", {}) or {}
            tcp = rec.get("tcp", {}) or {}
            # In pcap replay mode Suricata stamps the top-level "timestamp" with the capture
            # start time; the flow's own timing is in flow.start / flow.end. Prefer flow.end
            # (when the flow closed), which matches the live-mode record timestamp.
            flow_end = parse_ts(fl.get("end")) if fl.get("end") else 0.0
            flow_start = parse_ts(fl.get("start")) if fl.get("start") else 0.0
            flow_ts = flow_end or flow_start or ts
            out.append(
                Event(
                    **{**base, "ts": flow_ts},
                    kind="flow",
                    bytes_tx=_int(fl.get("bytes_toserver")),
                    bytes_rx=_int(fl.get("bytes_toclient")),
                    pkts_tx=_int(fl.get("pkts_toserver")),
                    pkts_rx=_int(fl.get("pkts_toclient")),
                    syn_only=bool(tcp.get("syn")) and not bool(tcp.get("synack")) and not bool(tcp.get("ack")),
                    extra={"flow_state": fl.get("state", ""), "reason": fl.get("reason", ""), "flow_start": fl.get("start", ""), "flow_end": fl.get("end", "")},
                )
            )
        elif et == "http":
            h = rec.get("http", {}) or {}
            out.append(
                Event(
                    **base,
                    kind="http",
                    host=h.get("hostname", "") or "",
                    url=h.get("url", "") or "",
                    method=h.get("http_method", "") or "",
                    ua=h.get("http_user_agent", "") or "",
                    status=_int(h.get("status")),
                    bytes_tx=_int(h.get("request_body_len")),
                    bytes_rx=_int(h.get("length")),
                    extra={"content_type": h.get("http_content_type", "")},
                )
            )
        elif et == "dns":
            d = rec.get("dns", {}) or {}
            out.append(
                Event(
                    **base,
                    kind="dns",
                    host=d.get("rrname", "") or "",
                    details=d.get("rrtype", "") or "",
                    extra={"rcode": d.get("rcode", "")},
                )
            )
        elif et == "tls":
            t = rec.get("tls", {}) or {}
            ja3 = (t.get("ja3") or {}).get("hash", "") if isinstance(t.get("ja3"), dict) else ""
            ja4 = t.get("ja4", "") or ""
            out.append(Event(**base, kind="tls", host=t.get("sni", "") or "", extra={"ja3": ja3, "ja4": ja4}))
        elif et == "alert":
            a = rec.get("alert", {}) or {}
            out.append(
                Event(
                    **base,
                    kind="alert",
                    details=a.get("signature", "") or "",
                    extra={"signature_id": a.get("signature_id"), "category": a.get("category", ""), "severity": a.get("severity")},
                )
            )
        elif et == "fileinfo":
            f = rec.get("fileinfo", {}) or {}
            out.append(
                Event(
                    **base,
                    kind="fileinfo",
                    details=f.get("filename", "") or "",
                    extra={"sha256": f.get("sha256", ""), "size": f.get("size", 0), "magic": f.get("magic", "")},
                )
            )
    return out


# --------------------------------------------------------------------------- Sysmon XML

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def _sysmon_event_data(ev: ET.Element) -> dict[str, str]:
    data: dict[str, str] = {}
    for d in ev.iter():
        tag = d.tag.split("}")[-1]
        if tag == "Data" and d.attrib.get("Name"):
            data[d.attrib["Name"]] = (d.text or "").strip()
    return data


def events_from_sysmon(xml_text: str) -> list[Event]:
    out: list[Event] = []
    if not xml_text.strip():
        return out
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        # maybe multiple <Event> roots: wrap
        try:
            root = ET.fromstring(f"<Events>{xml_text}</Events>")
        except ET.ParseError:
            return out
    events = [root] if root.tag.endswith("Event") else list(root.iter(f"{_NS}Event")) or [e for e in root.iter() if e.tag.endswith("Event")]
    for ev in events:
        sys_el = None
        for ch in ev:
            if ch.tag.endswith("System"):
                sys_el = ch
                break
        if sys_el is None:
            continue
        eid = 0
        computer = ""
        tcreated = ""
        for ch in sys_el:
            t = ch.tag.split("}")[-1]
            if t == "EventID":
                eid = _int(ch.text)
            elif t == "Computer":
                computer = (ch.text or "").strip()
            elif t == "TimeCreated":
                tcreated = ch.attrib.get("SystemTime", "")
        ts = parse_ts(tcreated)
        d = _sysmon_event_data(ev)
        image = d.get("Image", "")
        cmd = d.get("CommandLine", "")
        user = d.get("User", "")
        parent = d.get("ParentImage", "")
        if eid == 1:
            out.append(Event(ts=ts, source="sysmon", kind="process", hostname=computer, image=image, cmdline=cmd, parent=parent, user=user, extra={"event_id": 1, "pid": d.get("ProcessId", ""), "ppid": d.get("ParentProcessId", ""), "parent_cmdline": d.get("ParentCommandLine", "")}))
        elif eid == 11:
            out.append(Event(ts=ts, source="sysmon", kind="filecreate", hostname=computer, image=image, target=d.get("TargetFilename", ""), user=user, extra={"event_id": 11}))
        elif eid == 13:
            out.append(Event(ts=ts, source="sysmon", kind="registry", hostname=computer, image=image, target=d.get("TargetObject", ""), details=d.get("Details", ""), user=user, extra={"event_id": 13}))
        elif eid == 3:
            out.append(Event(ts=ts, source="sysmon", kind="netconnect", hostname=computer, image=image, dest_ip=d.get("DestinationIp", ""), dest_port=_int(d.get("DestinationPort")), proto=d.get("Protocol", ""), user=user, extra={"event_id": 3, "initiated": d.get("Initiated", "")}))
        elif eid == 22:
            out.append(Event(ts=ts, source="sysmon", kind="dns", hostname=computer, image=image, host=d.get("QueryName", ""), details=d.get("QueryResults", ""), user=user, extra={"event_id": 22}))
        elif eid == 19 or eid == 20 or eid == 21:
            # WMI / named pipe / WMI consumer - keep as generic
            out.append(Event(ts=ts, source="sysmon", kind="other", hostname=computer, image=image, details=d.get("EventType", "") or d.get("PipeName", "") or d.get("Consumer", ""), user=user, extra={"event_id": eid}))
    return out


# --------------------------------------------------------------------------- web access logs

_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) (?P<proto>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)(?: "[^"]*" "(?P<ua>[^"]*)")?'
)
_ISO = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) (?P<proto>[^"]+)" (?P<status>\d{3}) (?P<size>\S+)'
)


def _apache_ts(s: str) -> float:
    try:
        dt = datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z")
        return dt.timestamp()
    except ValueError:
        return 0.0


def events_from_access_log(lines: Iterable[str]) -> list[Event]:
    out: list[Event] = []
    for line in lines:
        m = _COMBINED.match(line.strip())
        if not m:
            continue
        ua = m.groupdict().get("ua") or ""
        out.append(
            Event(
                ts=_apache_ts(m.group("time")),
                source="web",
                kind="access",
                src_ip=m.group("ip"),
                method=m.group("method"),
                url=m.group("url"),
                status=_int(m.group("status")),
                bytes_rx=_int(m.group("size") if m.group("size").isdigit() else 0),
                ua=ua,
                proto="TCP",
            )
        )
    return out


# --------------------------------------------------------------------------- auth logs

_AUTH_FAIL = re.compile(r"Failed (?P<method>password|publickey|none) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_AUTH_OK = re.compile(r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)")
_SYSLOG_TS = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<hms>\d{2}:\d{2}:\d{2})")


def events_from_auth_log(lines: Iterable[str], year: int = 2026, tz_offset_hours: int = 0) -> list[Event]:
    out: list[Event] = []
    for line in lines:
        ts = 0.0
        m = _SYSLOG_TS.match(line)
        if m:
            try:
                dt = datetime.strptime(f"{year} {m.group('mon')} {m.group('day')} {m.group('hms')}", "%Y %b %d %H:%M:%S")
                ts = dt.replace(tzinfo=timezone.utc).timestamp() - tz_offset_hours * 3600
            except ValueError:
                ts = 0.0
        fm = _AUTH_FAIL.search(line)
        if fm:
            out.append(Event(ts=ts, source="auth", kind="logon", src_ip=fm.group("ip"), src_port=_int(fm.group("port")), user=fm.group("user"), success=False, details=f"Failed {fm.group('method')}"))
            continue
        om = _AUTH_OK.search(line)
        if om:
            out.append(Event(ts=ts, source="auth", kind="logon", src_ip=om.group("ip"), src_port=_int(om.group("port")), user=om.group("user"), success=True, details=f"Accepted {om.group('method')}"))
    return out


# --------------------------------------------------------------------------- generic JSONL


def events_from_jsonl(lines: Iterable[str]) -> list[Event]:
    out: list[Event] = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and "ts" in rec and "kind" in rec and rec.get("source"):
            ev = Event(**{k: rec[k] for k in rec if k in Event.__dataclass_fields__ and k != "extra"})
            ev.ts = parse_ts(ev.ts)
            out.append(ev)
    return out


# --------------------------------------------------------------------------- directory loader


def load_events(path: str | Path) -> list[Event]:
    """Load events from a file or directory.

    Recognised file names / patterns:
      eve*.json          Suricata EVE JSON lines
      sysmon*.xml        Sysmon XML export
      access*.log        Apache/nginx combined access log
      auth.log           Linux auth log (sshd)
      *.jsonl            generic Event JSON lines
    """
    p = Path(path)
    files: list[Path]
    if p.is_dir():
        files = sorted(f for f in p.rglob("*") if f.is_file())
    else:
        files = [p]
    events: list[Event] = []
    for f in files:
        name = f.name.lower()
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if name.startswith("eve") and name.endswith(".json"):
            events.extend(events_from_suricata(text.splitlines()))
        elif name.startswith("sysmon") and name.endswith(".xml"):
            events.extend(events_from_sysmon(text))
        elif name.startswith("access") and (name.endswith(".log") or name.endswith(".log.1")):
            events.extend(events_from_access_log(text.splitlines()))
        elif name == "auth.log" or name.startswith("auth.log"):
            events.extend(events_from_auth_log(text.splitlines()))
        elif name.endswith(".jsonl"):
            events.extend(events_from_jsonl(text.splitlines()))
    events.sort(key=lambda e: (e.ts, e.source, e.kind, e.src_ip, e.dest_ip))
    return events
