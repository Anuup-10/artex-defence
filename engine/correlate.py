"""Incident correlation: cluster findings into incidents, score risk, build timeline."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256

from .attck import SEVERITY, technique_name, techniques_for
from .models import Event, Finding

DEFAULT_WINDOW_S = 300.0


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _severity_band(score: int) -> str:
    if score >= 85:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def correlate(findings: list[Finding], events: list[Event] | None = None, window_s: float = DEFAULT_WINDOW_S) -> list[dict]:
    """Union-find over findings that share an actor/related indicator within window_s."""
    n = len(findings)
    if n == 0:
        return []
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    order = sorted(range(n), key=lambda i: findings[i].ts)
    # index by indicator -> list of finding indexes
    by_ind: dict[str, list[int]] = defaultdict(list)
    for i in order:
        f = findings[i]
        # An actor is also an indicator other findings can point at via `related`
        # (e.g. endpoint findings referencing the source IP, or network findings
        # referencing a scanned host IP).
        inds = {f"actor:{f.actor}", f"rel:{f.actor}"} if f.actor else set()
        for r in f.related:
            if r:
                inds.add(f"rel:{r}")
        for ind in inds:
            for j in by_ind[ind]:
                if abs(findings[i].ts - findings[j].ts) <= window_s:
                    union(i, j)
            by_ind[ind].append(i)
        # also link different actors that share a related indicator: handled by rel index
        # (an actor IP appears as rel on endpoint findings)

    clusters: dict[int, list[int]] = defaultdict(list)
    for i in range(n):
        clusters[find(i)].append(i)

    incidents: list[dict] = []
    for members in clusters.values():
        fs = sorted((findings[i] for i in members), key=lambda f: (f.ts, f.rule))
        start, end = fs[0].ts, fs[-1].ts
        rules = sorted({f.rule for f in fs})
        score = min(100, sum(SEVERITY.get(r, 20) for r in rules))
        techs = sorted({t for f in fs for t in f.techniques})
        actors = sorted({f.actor for f in fs if f.actor})
        related = sorted({r for f in fs for r in f.related if r})
        first_actor = fs[0].actor or "unknown"
        inc_id = f"INC-{datetime.fromtimestamp(start, tz=timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{sha256(first_actor.encode()).hexdigest()[:6]}"
        # timeline: findings + events from actors/related within [start-window, end+window]
        timeline = []
        if events:
            lo, hi = start - 60, end + 60
            keys = set(actors) | set(related)
            for e in events:
                if not (lo <= e.ts <= hi):
                    continue
                if e.src_ip in keys or e.dest_ip in keys or (e.hostname and e.hostname in keys):
                    timeline.append(
                        {
                            "ts": e.ts,
                            "time": _iso(e.ts),
                            "source": e.source,
                            "kind": e.kind,
                            "src": e.src_ip or e.hostname,
                            "dst": f"{e.dest_ip}:{e.dest_port}" if e.dest_port else (e.host or e.target or ""),
                            "detail": (e.url or e.cmdline or e.details or e.image or e.ua or "")[:200],
                        }
                    )
            timeline.sort(key=lambda r: r["ts"])
            timeline = timeline[:500]
        incidents.append(
            {
                "incident_id": inc_id,
                "start": start,
                "end": end,
                "start_iso": _iso(start),
                "end_iso": _iso(end),
                "duration_s": round(end - start, 3),
                "score": score,
                "severity": _severity_band(score),
                "actors": actors,
                "related": related,
                "rules": rules,
                "techniques": techs,
                "findings": [f.to_dict() for f in fs],
                "timeline": timeline,
                "title": _title(rules, actors),
            }
        )
    incidents.sort(key=lambda x: (-x["score"], x["start"]))
    return incidents


def _title(rules: list[str], actors: list[str]) -> str:
    who = actors[0] if actors else "unknown"
    if "TOOL_CHAIN" in rules and ("WEB_SHELL_DROP" in rules or "WEBSHELL_CHILD_PROCESS" in rules):
        return f"Agentic intrusion chain from {who}: scan, exploit, web shell and outbound C2"
    if "WEB_SHELL_DROP" in rules or "WEBSHELL_CHILD_PROCESS" in rules:
        return f"Web shell activity attributed to {who}"
    if "SCAN_BURST" in rules and "AOF_USER_AGENT" in rules:
        return f"ARTEX-class agentic scanning from {who}"
    if "SCAN_BURST" in rules:
        return f"High-velocity scanning from {who}"
    if "CREDENTIAL_BURST" in rules:
        return f"Credential spraying from {who}"
    if "C2_OUTBOUND" in rules:
        return f"Suspicious outbound command-and-control traffic from {who}"
    return f"Detection cluster for {who}"


def summarise(findings: list[Finding], incidents: list[dict]) -> dict:
    by_rule: dict[str, int] = defaultdict(int)
    by_layer: dict[str, int] = defaultdict(int)
    by_technique: dict[str, int] = defaultdict(int)
    for f in findings:
        by_rule[f.rule] += 1
        by_layer[f.layer] += 1
        for t in f.techniques:
            by_technique[t] += 1
    return {
        "findings": len(findings),
        "incidents": len(incidents),
        "by_rule": dict(sorted(by_rule.items())),
        "by_layer": dict(sorted(by_layer.items())),
        "by_technique": {k: {"count": v, "name": technique_name(k)} for k, v in sorted(by_technique.items())},
    }
