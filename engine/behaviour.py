"""Behavioural layer: velocity, tool-chain sequencing, outbound C2 and credential bursts.

Rules:
  SCAN_BURST        - sliding-window connection / unique-port / unique-host / SYN-only bursts (EWMA + z-score)
  C2_OUTBOUND       - short outbound flows to non-standard ports or direct-to-IP HTTP with shell-like UA
  TOOL_CHAIN        - per-actor state machine recon -> exploit -> exec -> C2 within a window
  CREDENTIAL_BURST  - many failed logons from one source in a short window
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .attck import SEVERITY, techniques_for
from .models import Event, Finding

# --------------------------------------------------------------------------- tunables (overridable via config dict)

DEFAULTS: dict = {
    "window_s": 60.0,
    "scan_min_flows": 25,
    "scan_min_ports": 15,
    "scan_min_hosts": 8,
    "scan_min_syn_only": 20,
    "scan_z": 3.0,
    "ewma_alpha": 0.2,
    "c2_min_flows": 2,
    "c2_max_bytes": 20000,
    "cred_fail_threshold": 10,
    "cred_window_s": 60.0,
    "chain_window_s": 300.0,
    "http_error_ratio": 0.3,
    # asset-inventory mapping used to attribute endpoint (Sysmon) stages to the network actor
    "host_ip_map": {"kali-lab": "127.0.0.1"},
}

NON_STANDARD_C2_PORTS = {4444, 4445, 1337, 31337, 8081, 8443, 9001, 6667, 5555, 12345, 54321}
SHELL_UA = ("curl/", "wget/", "python-requests", "python-urllib", "go-http-client", "powershell", "netcat", "ncat", "mozilla/5.0 (compatible; msie", "libwww-perl")


def _ev(e: Event) -> dict:
    return {
        "ts": e.ts,
        "source": e.source,
        "kind": e.kind,
        "src_ip": e.src_ip,
        "dest_ip": e.dest_ip,
        "src_port": e.src_port,
        "dest_port": e.dest_port,
        "host": e.host,
        "url": e.url[:300],
        "method": e.method,
        "status": e.status,
        "ua": e.ua[:200],
        "bytes_tx": e.bytes_tx,
        "bytes_rx": e.bytes_rx,
        "hostname": e.hostname,
        "image": e.image,
        "user": e.user,
        "cmdline": e.cmdline[:300],
    }


@dataclass
class _ActorState:
    flows: deque = field(default_factory=deque)
    ports: deque = field(default_factory=deque)
    hosts: deque = field(default_factory=deque)
    syn: deque = field(default_factory=deque)
    http: deque = field(default_factory=deque)


class _Ewma:
    """EWMA mean/variance tracker for a per-second rate."""

    def __init__(self, alpha: float = 0.2):
        self.alpha = alpha
        self.mean = 0.0
        self.var = 1.0
        self.n = 0

    def update(self, x: float) -> tuple[float, float]:
        """Return (zscore, mean) before update."""
        if self.n == 0:
            self.mean, self.var, self.n = x, max(x, 1.0), 1
            return 0.0, x
        std = math.sqrt(max(self.var, 1e-6))
        z = (x - self.mean) / std
        diff = x - self.mean
        self.mean += self.alpha * diff
        self.var = (1 - self.alpha) * (self.var + self.alpha * diff * diff)
        self.n += 1
        return z, self.mean


def _prune(dq: deque, now: float, window: float) -> None:
    while dq and dq[0][0] < now - window:
        dq.popleft()


def _rate_metrics(st: _ActorState, now: float, window: float) -> dict:
    _prune(st.flows, now, window)
    _prune(st.ports, now, window)
    _prune(st.hosts, now, window)
    _prune(st.syn, now, window)
    span = max(1.0, min(window, now - (st.flows[0][0] if st.flows else now) + 1.0))
    flows = len(st.flows)
    ports = len({p for _, p in st.ports})
    hosts = len({h for _, h in st.hosts})
    syn = len(st.syn)
    return {"flows": flows, "ports": ports, "hosts": hosts, "syn": syn, "rate": flows / span, "window": span}


def detect_behaviour(events: list[Event], cfg: dict | None = None, host_ip_map: dict[str, str] | None = None) -> list[Finding]:
    c = dict(DEFAULTS)
    if cfg:
        c.update(cfg)
    if host_ip_map is not None:
        c["host_ip_map"] = host_ip_map
    window = float(c["window_s"])
    chain_window = float(c["chain_window_s"])
    findings: list[Finding] = []

    # ---------------- SCAN_BURST (network flows only; exclude DNS)
    flow_events = [e for e in events if e.kind == "flow" and e.src_ip]
    by_src: dict[str, _ActorState] = defaultdict(_ActorState)
    ewma_by_src: dict[str, _Ewma] = defaultdict(lambda: _Ewma(c["ewma_alpha"]))
    last_scan_emit: dict[str, float] = {}

    for e in flow_events:
        st = by_src[e.src_ip]
        st.flows.append((e.ts, e.dest_ip))
        st.ports.append((e.ts, e.dest_port))
        st.hosts.append((e.ts, e.dest_ip))
        if e.syn_only:
            st.syn.append((e.ts, 1))
        m = _rate_metrics(st, e.ts, window)
        # the tracker is updated and evaluated at most once per window per source, so a
        # sustained scan yields one SCAN_BURST finding per source per window
        if e.ts - last_scan_emit.get(e.src_ip, -1e9) < window:
            continue
        z, _mean = ewma_by_src[e.src_ip].update(m["rate"])
        reasons = []
        # a burst of plain HTTP keep-alive/reuse flows to ONE port is normal browsing, not a scan:
        # the flow-count criterion therefore only counts when the source also touches several ports.
        if m["flows"] >= c["scan_min_flows"] and m["ports"] >= 10:
            reasons.append(f"{m['flows']} flows/{window:.0f}s across {m['ports']} ports")
        if m["ports"] >= c["scan_min_ports"]:
            reasons.append(f"{m['ports']} unique ports")
        if m["hosts"] >= c["scan_min_hosts"]:
            reasons.append(f"{m['hosts']} unique hosts")
        if m["syn"] >= c["scan_min_syn_only"]:
            reasons.append(f"{m['syn']} SYN-only")
        if z >= c["scan_z"] and m["flows"] >= 10 and m["ports"] >= 5:
            reasons.append(f"rate z={z:.1f} (baseline {_mean:.1f}/s)")
        if reasons:
            last_scan_emit[e.src_ip] = e.ts
            evs = [ev for ev in flow_events if ev.src_ip == e.src_ip and e.ts - window < ev.ts <= e.ts][:40]
            findings.append(
                Finding(
                    rule="SCAN_BURST",
                    ts=e.ts,
                    severity=SEVERITY["SCAN_BURST"],
                    actor=e.src_ip,
                    summary=f"High-velocity scan from {e.src_ip}: " + ", ".join(reasons),
                    techniques=techniques_for("SCAN_BURST"),
                    evidence=[_ev(ev) for ev in evs],
                    layer="behavioural",
                    key=f"scan|{e.src_ip}",
                    related=sorted({ev.dest_ip for ev in evs if ev.dest_ip}),
                )
            )

    # ---------------- C2_OUTBOUND
    # repeated short outbound flows to non-standard ports, or HTTP on a non-standard port with a shell-like UA.
    # A single short flow to a non-standard port is usually a scan probe, so C2 needs repeated
    # connections (beaconing) to the same destination before it fires.
    c2_seen: set[tuple[str, str, int]] = set()
    c2_flows: dict[tuple[str, str, int], list[Event]] = defaultdict(list)
    for e in events:
        if e.kind == "flow" and e.dest_port in NON_STANDARD_C2_PORTS and e.bytes_rx + e.bytes_tx < c["c2_max_bytes"]:
            key = (e.src_ip, e.dest_ip, e.dest_port)
            c2_flows[key].append(e)
            if key not in c2_seen and len(c2_flows[key]) >= c["c2_min_flows"]:
                c2_seen.add(key)
                findings.append(
                    Finding(
                        rule="C2_OUTBOUND",
                        ts=e.ts,
                        severity=SEVERITY["C2_OUTBOUND"],
                        actor=e.src_ip,
                        summary=f"{len(c2_flows[key])} short outbound flows to non-standard port {e.dest_port} on {e.dest_ip} from {e.src_ip} ({e.bytes_tx}B tx / {e.bytes_rx}B rx)",
                        techniques=techniques_for("C2_OUTBOUND"),
                        evidence=[_ev(ev) for ev in c2_flows[key][:10]],
                        layer="behavioural",
                        key=f"c2|{e.src_ip}|{e.dest_ip}|{e.dest_port}",
                        related=[e.dest_ip],
                    )
                )
        elif e.kind == "http" and e.method in ("POST", "GET") and e.dest_ip and e.dest_port in NON_STANDARD_C2_PORTS and e.ua:
            ua_l = e.ua.lower()
            if any(s in ua_l for s in SHELL_UA):
                key = (e.src_ip, e.dest_ip, e.dest_port)
                if key not in c2_seen:
                    c2_seen.add(key)
                    findings.append(
                        Finding(
                            rule="C2_OUTBOUND",
                            ts=e.ts,
                            severity=SEVERITY["C2_OUTBOUND"],
                            actor=e.src_ip,
                            summary=f"HTTP {e.method} to non-standard port {e.dest_port} on {e.dest_ip} with shell-like UA ({e.ua[:60]})",
                            techniques=techniques_for("C2_OUTBOUND"),
                            evidence=[_ev(e)],
                            layer="behavioural",
                            key=f"c2|{e.src_ip}|{e.dest_ip}|{e.dest_port}",
                            related=[e.dest_ip],
                        )
                    )

    # ---------------- CREDENTIAL_BURST (auth failures)
    # one finding per source IP per campaign: the rule re-arms only after the source has
    # been quiet (no failed logon) for a full cred_window_s.
    cred_window = float(c["cred_window_s"])
    fail_src: dict[str, deque] = defaultdict(deque)
    last_fail: dict[str, float] = {}
    cred_emitted: set[str] = set()
    for e in events:
        if e.kind == "logon" and not e.success and e.src_ip:
            if e.src_ip in last_fail and e.ts - last_fail[e.src_ip] > cred_window:
                cred_emitted.discard(e.src_ip)  # silent for a full window: a new campaign may be reported
            last_fail[e.src_ip] = e.ts
            fail_src[e.src_ip].append((e.ts, e.user))
            dq = fail_src[e.src_ip]
            while dq and dq[0][0] < e.ts - cred_window:
                dq.popleft()
            users = {u for _, u in dq}
            if len(dq) >= c["cred_fail_threshold"] and e.src_ip not in cred_emitted:
                cred_emitted.add(e.src_ip)
                findings.append(
                    Finding(
                        rule="CREDENTIAL_BURST",
                        ts=e.ts,
                        severity=SEVERITY["CREDENTIAL_BURST"],
                        actor=e.src_ip,
                        summary=f"{len(dq)} failed logons from {e.src_ip} in {cred_window:.0f}s across {len(users)} user(s)",
                        techniques=techniques_for("CREDENTIAL_BURST"),
                        evidence=[{"ts": t, "src_ip": e.src_ip, "user": u} for t, u in list(dq)[:40]],
                        layer="behavioural",
                        key=f"cred|{e.src_ip}",
                        related=sorted(users),
                    )
                )

    # ---------------- TOOL_CHAIN
    findings.extend(_tool_chain(events, chain_window, window, c.get("host_ip_map") or {}, float(c["http_error_ratio"])))
    findings.sort(key=lambda f: (f.ts, f.rule, f.actor))
    return findings


def _tool_chain(events: list[Event], chain_window: float, window: float, host_ip_map: dict[str, str] | None = None, http_error_ratio: float = 0.3) -> list[Finding]:
    """Per-actor stages: RECON -> EXPLOIT -> EXEC -> C2.

    Actor is a source IP for network stages; for endpoint stages (Sysmon) the hostname is
    resolved to that source IP through the asset-inventory map (host_ip_map), so endpoint
    stages merge with the network stages of the same actor. Unmapped hosts keep the hostname
    as the actor and are judged on endpoint stages alone. A TOOL_CHAIN finding fires at the
    first moment an actor has >= 3 distinct stages, or RECON->EXPLOIT->EXEC (the core
    intrusion path), inside a sliding chain_window ending at that stage event.
    """
    stages: dict[str, dict[str, list[tuple[float, Event]]]] = defaultdict(lambda: defaultdict(list))

    # Network-side stage detection
    flow_win: dict[str, deque] = defaultdict(deque)
    http_win: dict[str, deque] = defaultdict(deque)
    for e in events:
        if e.kind == "flow" and e.src_ip:
            dq = flow_win[e.src_ip]
            dq.append((e.ts, e.dest_port, e.dest_ip))
            while dq and dq[0][0] < e.ts - window:
                dq.popleft()
            if len(dq) >= 20 and len({p for _, p, _ in dq}) >= 10:
                stages[e.src_ip]["RECON"].append((e.ts, e))
        elif e.kind == "http" and e.src_ip:
            dq = http_win[e.src_ip]
            dq.append((e.ts, e.status, e.url))
            while dq and dq[0][0] < e.ts - window:
                dq.popleft()
            errs = sum(1 for _, s, _ in dq if s in (400, 401, 403, 404, 500, 502, 503))
            # exploit: many requests then a 2xx/3xx to a sensitive path or just a high request rate
            if len(dq) >= 10 and errs / max(1, len(dq)) >= http_error_ratio and e.status in (200, 201, 204, 301, 302):
                stages[e.src_ip]["EXPLOIT"].append((e.ts, e))
        elif e.kind == "logon" and e.success and e.src_ip:
            # remote interactive logon from a scanning source (SMB/WinRM/SSH)
            stages[e.src_ip]["EXEC"].append((e.ts, e))

    # Endpoint-side stages (Sysmon). The asset-inventory map (host_ip_map) resolves a
    # hostname to the IP that the network sensor sees, so endpoint stages (EXEC, C2)
    # merge with the network stages (RECON, EXPLOIT) of the same actor. Unmapped hosts
    # keep the hostname as the actor and are judged on endpoint stages alone.
    ip_map = {k.lower(): v for k, v in (host_ip_map or {}).items() if k and v}
    for e in events:
        if e.kind == "process" and e.cmdline:
            actor = ip_map.get((e.hostname or "").lower(), e.hostname or "endpoint")
            cmd_l = e.cmdline.lower()
            if any(k in cmd_l for k in ("certutil", "powershell", "cmd.exe", "curl", "wget", "netcat", "ncat", "nc ")):
                stages[actor]["EXEC"].append((e.ts, e))
        elif e.kind == "netconnect" and e.dest_ip and e.dest_port:
            actor = ip_map.get((e.hostname or "").lower(), e.hostname or "endpoint")
            if e.dest_port in NON_STANDARD_C2_PORTS or (e.image and any(x in e.image.lower() for x in ("curl", "powershell", "cmd.exe", "nc", "ncat", "python"))):
                stages[actor]["C2"].append((e.ts, e))

    out: list[Finding] = []
    for actor, st in stages.items():
        # (ts, stage, Event) for this actor, sorted by time so the window slides forward
        items = sorted(((t, stage, ev) for stage, lst in st.items() for t, ev in lst), key=lambda x: (x[0], x[1]))
        left = 0
        for right, (t_end, _, _) in enumerate(items):
            while items[left][0] < t_end - chain_window:
                left += 1
            win = items[left:right + 1]
            win_stages = {stage for _, stage, _ in win}
            if len(win_stages) >= 3 or {"RECON", "EXPLOIT", "EXEC"} <= win_stages:
                t0 = win[0][0]
                evs = [ev for _, _, ev in win][:60]
                seq = " -> ".join(sorted(win_stages, key=lambda s: min(t for t, stg, _ in win if stg == s)))
                out.append(
                    Finding(
                        rule="TOOL_CHAIN",
                        ts=t_end,
                        severity=SEVERITY["TOOL_CHAIN"],
                        actor=actor,
                        summary=f"Tool-chain sequence from {actor} within {t_end - t0:.0f}s: {seq}",
                        techniques=techniques_for("TOOL_CHAIN"),
                        evidence=[_ev(ev) for ev in evs],
                        layer="behavioural",
                        key=f"chain|{actor}",
                        related=sorted({ev.dest_ip for ev in evs if ev.dest_ip}),
                    )
                )
                break
    return out
