"""Report writers: alerts.json, incidents.json, report.html, timeline.csv, iocs.csv, manifest."""
from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

from .attck import RULE_TECHNIQUES, SEVERITY, SIGNATURE_RULES, technique_name
from .correlate import summarise

LIMITATIONS = [
    "Results come from a controlled virtual lab with scripted scenarios and a small synthetic corpus, not from a production network or a commercial EDR benchmark.",
    "Detection latency reported here is lab time-to-detect (first malicious event to alert) and must not be presented as live endpoint latency.",
    "Encrypted HTTPS payloads are not inspected; only flow metadata (volumes, ports, timing) is available for TLS traffic.",
    "Low-and-slow or rate-limited agents may fall below velocity thresholds; this is an acknowledged boundary of the behavioural layer.",
    "Benign scanners, backups and administrative automation can resemble agentic behaviour and require allowlisting/tuning.",
]


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _csv_safe(v: str) -> str:
    s = str(v)
    if s and s[0] in "=+-@\t\r":
        return "'" + s
    return s


def write_outputs(out_dir: str | Path, findings: list, incidents: list[dict], events: list | None = None, meta: dict | None = None) -> dict:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    meta = meta or {}
    summary = summarise(findings, incidents)
    generated = []

    alerts = [f.to_dict() for f in findings]
    (out / "alerts.json").write_text(json.dumps(alerts, indent=2), encoding="utf-8")
    (out / "incidents.json").write_text(json.dumps(incidents, indent=2), encoding="utf-8")
    (out / "summary.json").write_text(json.dumps({"meta": meta, "summary": summary, "limitations": LIMITATIONS}, indent=2), encoding="utf-8")

    # timeline.csv
    with (out / "timeline.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["incident_id", "time_utc", "source", "kind", "src", "dst", "detail"])
        for inc in incidents:
            for row in inc["timeline"]:
                w.writerow([inc["incident_id"], row["time"], _csv_safe(row["source"]), _csv_safe(row["kind"]), _csv_safe(row["src"]), _csv_safe(row["dst"]), _csv_safe(row["detail"])])

    # iocs.csv (hashed); first_seen is the earliest evidence timestamp across all incidents
    iocs: dict[tuple[str, str], dict] = {}
    for inc in incidents:
        for f in inc["findings"]:
            for ev in f["evidence"]:
                ev_ts = ev.get("ts")
                for typ, val in (("ip", ev.get("src_ip")), ("ip", ev.get("dest_ip")), ("domain", ev.get("host")), ("url", ev.get("url")), ("ua", ev.get("ua")), ("cmdline", ev.get("cmdline"))):
                    if val and not (typ == "ip" and val in ("", "0.0.0.0")):
                        key = (typ, str(val)[:300])
                        if key not in iocs:
                            iocs[key] = {"type": typ, "value": str(val)[:300], "sha256": sha256(str(val).encode()).hexdigest(), "first_seen": ev_ts, "incident": inc["incident_id"], "rule": f["rule"]}
                        elif ev_ts is not None and (iocs[key]["first_seen"] is None or ev_ts < iocs[key]["first_seen"]):
                            iocs[key]["first_seen"] = ev_ts
                            iocs[key]["incident"] = inc["incident_id"]
                            iocs[key]["rule"] = f["rule"]
    with (out / "iocs.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["type", "value", "sha256", "first_seen_utc", "incident_id", "rule"])
        for ioc in sorted(iocs.values(), key=lambda r: (r["type"], r["value"])):
            w.writerow([_csv_safe(ioc["type"]), _csv_safe(ioc["value"]), ioc["sha256"], _iso(ioc["first_seen"] or 0), ioc["incident"], ioc["rule"]])

    # report.html (self-contained, escaped)
    html_doc = _render_html(findings, incidents, summary, meta)
    (out / "report.html").write_text(html_doc, encoding="utf-8")

    for name in ("alerts.json", "incidents.json", "summary.json", "timeline.csv", "iocs.csv", "report.html"):
        p = out / name
        generated.append({"file": name, "bytes": p.stat().st_size, "sha256": sha256(p.read_bytes()).hexdigest()})
    manifest = {"generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "meta": meta, "artifacts": generated, "limitations": LIMITATIONS}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"summary": summary, "manifest": manifest}


def _render_html(findings: list, incidents: list[dict], summary: dict, meta: dict) -> str:
    e = html.escape
    parts: list[str] = []
    parts.append("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>ARTEX Behavioural IDS - Incident Report</title>")
    parts.append(
        "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b1f24;background:#f6f8fa}h1,h2,h3{color:#0b3d62}"
        "table{border-collapse:collapse;width:100%;margin:12px 0;font-size:13px}th,td{border:1px solid #c9d1d9;padding:6px 8px;text-align:left;vertical-align:top}"
        "th{background:#e8eef5}.crit{background:#ffd7d5}.high{background:#ffe9c7}.med{background:#fff7c2}.low{background:#e2f5e3}"
        "code{background:#eef1f4;padding:1px 4px;border-radius:3px}.box{border-left:4px solid #0b3d62;background:#fff;padding:10px 14px;margin:12px 0}"
        ".lim{font-size:12px;color:#57606a}</style></head><body>"
    )
    parts.append("<h1>ARTEX Behavioural IDS &ndash; Incident Report</h1>")
    gen = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    parts.append(f"<p>Generated: {e(gen)} &middot; Events: {e(str(meta.get('events', 'n/a')))} &middot; Findings: {summary['findings']} &middot; Incidents: {summary['incidents']}</p>")
    if meta.get("scenario"):
        parts.append(f"<div class='box'><b>Scenario:</b> {e(str(meta['scenario']))}</div>")
    parts.append("<h2>Summary by rule</h2><table><tr><th>Rule</th><th>Layer</th><th>Severity</th><th>Findings</th><th>MITRE ATT&amp;CK</th></tr>")
    for rule, count in summary["by_rule"].items():
        layer = "signature" if rule in SIGNATURE_RULES else "behavioural"
        techs = ", ".join(f"{t} {technique_name(t)}" for t in RULE_TECHNIQUES.get(rule, []))
        parts.append(f"<tr><td><code>{e(rule)}</code></td><td>{layer}</td><td>{SEVERITY.get(rule, '')}</td><td>{count}</td><td>{e(techs)}</td></tr>")
    parts.append("</table>")
    parts.append("<h2>Incidents</h2>")
    for inc in incidents:
        cls = {"CRITICAL": "crit", "HIGH": "high", "MEDIUM": "med", "LOW": "low"}.get(inc["severity"], "")
        parts.append(f"<h3 class='{cls}' style='padding:6px'>{e(inc['incident_id'])} &ndash; {e(inc['title'])} ({inc['severity']} {inc['score']})</h3>")
        parts.append(f"<p>Window: {e(inc['start_iso'])} &rarr; {e(inc['end_iso'])} ({inc['duration_s']}s) &middot; Actors: {e(', '.join(inc['actors']))} &middot; Related: {e(', '.join(inc['related']) or '-')}</p>")
        parts.append("<p>Techniques: " + ", ".join(f"{e(t)} {e(technique_name(t))}" for t in inc["techniques"]) + "</p>")
        parts.append("<table><tr><th>Time (UTC)</th><th>Rule</th><th>Layer</th><th>Severity</th><th>Actor</th><th>Summary</th></tr>")
        for f in inc["findings"]:
            parts.append(
                f"<tr><td>{e(_iso(f['ts']))}</td><td><code>{e(f['rule'])}</code></td><td>{e(f['layer'])}</td><td>{f['severity']}</td><td>{e(f['actor'])}</td><td>{e(f['summary'])}</td></tr>"
            )
        parts.append("</table>")
        if inc["timeline"]:
            parts.append("<details><summary>Timeline (" + str(len(inc["timeline"])) + " events)</summary><table><tr><th>Time (UTC)</th><th>Source</th><th>Kind</th><th>Src</th><th>Dst</th><th>Detail</th></tr>")
            for row in inc["timeline"]:
                parts.append(f"<tr><td>{e(row['time'])}</td><td>{e(row['source'])}</td><td>{e(row['kind'])}</td><td>{e(str(row['src']))}</td><td>{e(str(row['dst']))}</td><td>{e(str(row['detail']))}</td></tr>")
            parts.append("</table></details>")
    parts.append("<h2>Limitations</h2><ul class='lim'>")
    for lim in LIMITATIONS:
        parts.append(f"<li>{e(lim)}</li>")
    parts.append("</ul></body></html>")
    return "".join(parts)
