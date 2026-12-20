"""Command line entry point: python -m engine <command> ..."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .attck import ALL_RULES, BEHAVIOURAL_RULES, SIGNATURE_RULES
from .behaviour import DEFAULTS, detect_behaviour
from .correlate import correlate
from .ingest import load_events
from .report import write_outputs
from .sigma_export import export_sigma
from .signature import detect_signature


def analyse(events, cfg: dict | None = None, layers: str = "both"):
    """Run selected layers and correlation. layers: both | signature | behavioural."""
    findings = []
    cfg = cfg or {}
    # asset inventory: config value wins, otherwise the lab default (kali-lab -> 127.0.0.1)
    ip_map = cfg.get("host_ip_map", DEFAULTS.get("host_ip_map"))
    if layers in ("both", "signature"):
        findings.extend(detect_signature(events, ip_map))
    if layers in ("both", "behavioural"):
        findings.extend(detect_behaviour(events, cfg))
    # dedupe: one finding per (rule, key); the same UA may arrive via Suricata and the access log
    seen: set[tuple[str, str]] = set()
    unique = []
    for f in sorted(findings, key=lambda f: (f.ts, f.rule, f.actor)):
        k = (f.rule, f.key)
        if k in seen:
            continue
        seen.add(k)
        unique.append(f)
    findings = unique
    incidents = correlate(findings, events)
    return findings, incidents


def cmd_analyse(args) -> int:
    events = load_events(args.input)
    cfg = {}
    if args.config:
        cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    findings, incidents = analyse(events, cfg, args.layers)
    meta = {"events": len(events), "input": str(args.input), "layers": args.layers, "scenario": args.scenario or ""}
    res = write_outputs(args.output, findings, incidents, events, meta)
    print(f"events={len(events)} findings={len(findings)} incidents={len(incidents)} -> {args.output}")
    for rule, n in res["summary"]["by_rule"].items():
        print(f"  {rule}: {n}")
    return 0


def cmd_sigma(args) -> int:
    names = export_sigma(args.output)
    print(f"wrote {len(names)} sigma rules -> {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="engine", description="ARTEX behavioural detection engine")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyse", help="analyse a directory/file of telemetry and write reports")
    a.add_argument("--input", "-i", required=True)
    a.add_argument("--output", "-o", required=True)
    a.add_argument("--config", default="")
    a.add_argument("--layers", choices=["both", "signature", "behavioural"], default="both")
    a.add_argument("--scenario", default="")
    a.set_defaults(func=cmd_analyse)

    s = sub.add_parser("sigma", help="export Sigma rules")
    s.add_argument("--output", "-o", default="rules/sigma")
    s.set_defaults(func=cmd_sigma)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
