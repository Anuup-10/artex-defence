"""Evaluation harness: compare engine findings against scenario ground truth.

Reads <evidence>/<scenario>/{ground_truth.json, report/alerts.json} produced by run_scenarios.py
and computes per-scenario and aggregate rule-level metrics, ablation and time-to-detect.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .attck import ALL_RULES, BEHAVIOURAL_RULES, SIGNATURE_RULES


def _load(p: Path, default=None):
    if not p.is_file():
        return default
    return json.loads(p.read_text(encoding="utf-8"))


def evaluate_scenario(sc_dir: Path, layer_filter: set[str] | None = None) -> dict | None:
    gt = _load(sc_dir / "ground_truth.json")
    alerts = _load(sc_dir / "report" / "alerts.json", [])
    if gt is None:
        return None
    detected = {a["rule"] for a in alerts}
    expected = set(gt.get("expected_rules", []))
    forbidden = set(gt.get("forbidden_rules", []))
    out_of_scope: set[str] = set()
    if layer_filter is not None:
        alerts = [a for a in alerts if a["rule"] in layer_filter]
        detected = {a["rule"] for a in alerts}
        # In ablation mode a rule that belongs to the excluded layer is not expected of
        # the active layer; it is reported as out-of-scope rather than as a miss. A rule
        # from the active layer that fires in a negative scenario is still a false positive.
        out_of_scope = expected - set(layer_filter)
        expected = expected & set(layer_filter)
    tp = sorted(expected & detected)
    fn = sorted(expected - detected)
    fp = sorted(detected - expected)
    # time-to-detect per detected expected rule. Access-log timestamps have one-second
    # resolution, so a finding derived from an access line can land just before
    # first_malicious_ts; clamp those sub-second negative offsets to 0.
    ttd = {}
    first_mal = gt.get("first_malicious_ts")
    for rule in tp:
        ts_list = [a["ts"] for a in alerts if a["rule"] == rule]
        if ts_list and first_mal:
            ttd[rule] = round(max(0.0, min(ts_list) - first_mal), 3)
    return {
        "scenario": gt.get("scenario", sc_dir.name),
        "expected": sorted(expected),
        "detected": sorted(detected),
        "tp_rules": tp,
        "fn_rules": fn,
        "fp_rules": fp,
        "forbidden_hit": sorted(detected & forbidden),
        "out_of_scope_rules": sorted(out_of_scope),
        "time_to_detect_s": ttd,
        "notes": gt.get("notes", ""),
        "events": gt.get("events"),
    }


def aggregate(rows: list[dict]) -> dict:
    tp = sum(len(r["tp_rules"]) for r in rows)
    fn = sum(len(r["fn_rules"]) for r in rows)
    fp = sum(len(r["fp_rules"]) for r in rows)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    scenarios_ok = sum(1 for r in rows if not r["fn_rules"] and not r["fp_rules"])
    return {
        "scenarios": len(rows),
        "scenarios_fully_detected": scenarios_ok,
        "tp_rules": tp,
        "fn_rules": fn,
        "fp_rules": fp,
        "precision": round(prec, 3),
        "recall": round(rec, 3),
        "f1": round(f1, 3),
        "forbidden_hits": sum(len(r["forbidden_hit"]) for r in rows),
    }


def run(evidence_dir: Path, out_path: Path) -> dict:
    rows = []
    for sc in sorted(p for p in evidence_dir.iterdir() if p.is_dir()):
        r = evaluate_scenario(sc)
        if r:
            rows.append(r)
    result = {"per_scenario": rows, "combined": aggregate(rows)}
    # ablation on the same evidence
    ablation = {}
    for name, filt in (("signature_only", set(SIGNATURE_RULES)), ("behavioural_only", set(BEHAVIOURAL_RULES)), ("combined", None)):
        ar = [evaluate_scenario(evidence_dir / r["scenario"], filt) for r in rows]
        ar = [x for x in ar if x]
        ablation[name] = aggregate(ar)
    result["ablation"] = ablation
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--out", default="evidence/evaluation.json")
    a = ap.parse_args()
    res = run(Path(a.evidence), Path(a.out))
    c = res["combined"]
    print(f"scenarios={c['scenarios']} fully_detected={c['scenarios_fully_detected']} tp={c['tp_rules']} fn={c['fn_rules']} fp={c['fp_rules']} precision={c['precision']} recall={c['recall']} f1={c['f1']}")
    for r in res["per_scenario"]:
        print(f"  {r['scenario']}: tp={r['tp_rules']} fn={r['fn_rules']} fp={r['fp_rules']} forbidden={r['forbidden_hit']} ttd={r['time_to_detect_s']}")


if __name__ == "__main__":
    main()
