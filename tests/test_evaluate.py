"""Unit tests for engine.evaluate (stdlib unittest)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.attck import BEHAVIOURAL_RULES, SIGNATURE_RULES
from engine.evaluate import aggregate, evaluate_scenario, run


def make_scenario(root: Path, name: str, gt: dict | None, alerts: list[dict] | None) -> Path:
    """Create <root>/<name>/{ground_truth.json, report/alerts.json}."""
    sc = root / name
    (sc / "report").mkdir(parents=True, exist_ok=True)
    if gt is not None:
        (sc / "ground_truth.json").write_text(json.dumps(gt), encoding="utf-8")
    if alerts is not None:
        (sc / "report" / "alerts.json").write_text(json.dumps(alerts), encoding="utf-8")
    return sc


def gt(scenario: str, expected=None, forbidden=None, first_mal=1000.0, notes="", events=None) -> dict:
    d = {
        "scenario": scenario,
        "expected_rules": list(expected or []),
        "forbidden_rules": list(forbidden or []),
        "first_malicious_ts": first_mal,
        "notes": notes,
    }
    if events is not None:
        d["events"] = events
    return d


class EvaluateScenarioTests(unittest.TestCase):
    def test_perfect_detection(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(
                Path(td),
                "S_perfect",
                gt("S_perfect", expected=["SCAN_BURST", "AOF_USER_AGENT"], forbidden=["TOOL_CHAIN"], notes="perfect", events=17),
                [
                    {"rule": "AOF_USER_AGENT", "ts": 1001.5, "actor": "10.0.0.5"},
                    {"rule": "AOF_USER_AGENT", "ts": 1003.0, "actor": "10.0.0.5"},
                    {"rule": "SCAN_BURST", "ts": 1000.123456, "actor": "10.0.0.5"},
                ],
            )
            r = evaluate_scenario(sc)
            self.assertIsNotNone(r)
            self.assertEqual(r["scenario"], "S_perfect")
            self.assertEqual(r["expected"], ["AOF_USER_AGENT", "SCAN_BURST"])
            self.assertEqual(r["detected"], ["AOF_USER_AGENT", "SCAN_BURST"])
            self.assertEqual(r["tp_rules"], ["AOF_USER_AGENT", "SCAN_BURST"])
            self.assertEqual(r["fn_rules"], [])
            self.assertEqual(r["fp_rules"], [])
            self.assertEqual(r["forbidden_hit"], [])
            self.assertEqual(r["out_of_scope_rules"], [])
            # earliest alert per rule minus first_malicious_ts, rounded to 3dp
            self.assertEqual(r["time_to_detect_s"], {"AOF_USER_AGENT": 1.5, "SCAN_BURST": 0.123})
            self.assertEqual(r["notes"], "perfect")
            self.assertEqual(r["events"], 17)

    def test_missed_rule_is_false_negative(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(
                Path(td),
                "S_miss",
                gt("S_miss", expected=["AOF_USER_AGENT", "SCAN_BURST"]),
                [{"rule": "AOF_USER_AGENT", "ts": 1002.25}],
            )
            r = evaluate_scenario(sc)
            self.assertEqual(r["tp_rules"], ["AOF_USER_AGENT"])
            self.assertEqual(r["fn_rules"], ["SCAN_BURST"])
            self.assertEqual(r["fp_rules"], [])
            self.assertEqual(r["time_to_detect_s"], {"AOF_USER_AGENT": 2.25})

    def test_unexpected_rule_is_false_positive(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(
                Path(td),
                "S_fp",
                gt("S_fp", expected=["AOF_USER_AGENT"]),
                [{"rule": "AOF_USER_AGENT", "ts": 1001.0}, {"rule": "C2_OUTBOUND", "ts": 1004.0}],
            )
            r = evaluate_scenario(sc)
            self.assertEqual(r["tp_rules"], ["AOF_USER_AGENT"])
            self.assertEqual(r["fn_rules"], [])
            self.assertEqual(r["fp_rules"], ["C2_OUTBOUND"])
            self.assertEqual(r["forbidden_hit"], [])
            self.assertEqual(r["detected"], ["AOF_USER_AGENT", "C2_OUTBOUND"])

    def test_forbidden_rule_firing_is_reported(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(
                Path(td),
                "S_forbidden",
                gt("S_forbidden", expected=["AOF_USER_AGENT"], forbidden=["SCAN_BURST", "TOOL_CHAIN"]),
                [{"rule": "AOF_USER_AGENT", "ts": 1001.0}, {"rule": "SCAN_BURST", "ts": 1002.0}],
            )
            r = evaluate_scenario(sc)
            self.assertEqual(r["forbidden_hit"], ["SCAN_BURST"])
            self.assertEqual(r["fp_rules"], ["SCAN_BURST"])
            self.assertEqual(r["tp_rules"], ["AOF_USER_AGENT"])
            self.assertEqual(r["fn_rules"], [])

    def test_missing_alerts_file_means_no_detections(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(Path(td), "S_no_alerts", gt("S_no_alerts", expected=["SCAN_BURST"]), None)
            r = evaluate_scenario(sc)
            self.assertEqual(r["detected"], [])
            self.assertEqual(r["tp_rules"], [])
            self.assertEqual(r["fn_rules"], ["SCAN_BURST"])
            self.assertEqual(r["fp_rules"], [])
            self.assertEqual(r["time_to_detect_s"], {})

    def test_defaults_when_optional_gt_fields_absent(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(Path(td), "S_dir_name", {"expected_rules": ["SCAN_BURST"]}, [])
            r = evaluate_scenario(sc)
            self.assertEqual(r["scenario"], "S_dir_name")  # falls back to directory name
            self.assertEqual(r["notes"], "")
            self.assertIsNone(r["events"])
            self.assertEqual(r["forbidden_hit"], [])

    def test_missing_ground_truth_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(Path(td), "S_no_gt", None, [{"rule": "SCAN_BURST", "ts": 1001.0}])
            self.assertIsNone(evaluate_scenario(sc))
            empty = Path(td) / "empty"
            empty.mkdir()
            self.assertIsNone(evaluate_scenario(empty))


class AblationLayerFilterTests(unittest.TestCase):
    def test_signature_filter_puts_behavioural_expected_rule_out_of_scope(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(
                Path(td),
                "S_ablate",
                gt("S_ablate", expected=["AOF_USER_AGENT", "SCAN_BURST", "WEB_SHELL_DROP"], forbidden=["TOOL_CHAIN"]),
                [
                    {"rule": "AOF_USER_AGENT", "ts": 1001.0},
                    {"rule": "SCAN_BURST", "ts": 1002.0},
                    {"rule": "WEB_SHELL_DROP", "ts": 1003.0},
                ],
            )
            r = evaluate_scenario(sc, layer_filter=set(SIGNATURE_RULES))
            self.assertEqual(r["expected"], ["AOF_USER_AGENT", "WEB_SHELL_DROP"])
            self.assertEqual(r["out_of_scope_rules"], ["SCAN_BURST"])
            self.assertEqual(r["tp_rules"], ["AOF_USER_AGENT", "WEB_SHELL_DROP"])
            self.assertEqual(r["fn_rules"], [])  # behavioural expected rule is NOT a miss
            self.assertEqual(r["fp_rules"], [])
            self.assertEqual(r["detected"], ["AOF_USER_AGENT", "WEB_SHELL_DROP"])  # SCAN_BURST alert filtered out
            self.assertEqual(r["time_to_detect_s"], {"AOF_USER_AGENT": 1.0, "WEB_SHELL_DROP": 3.0})

    def test_behavioural_filter_puts_signature_expected_rules_out_of_scope(self):
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(
                Path(td),
                "S_ablate",
                gt("S_ablate", expected=["AOF_USER_AGENT", "SCAN_BURST", "WEB_SHELL_DROP"]),
                [
                    {"rule": "AOF_USER_AGENT", "ts": 1001.0},
                    {"rule": "SCAN_BURST", "ts": 1002.0},
                    {"rule": "WEB_SHELL_DROP", "ts": 1003.0},
                ],
            )
            r = evaluate_scenario(sc, layer_filter=set(BEHAVIOURAL_RULES))
            self.assertEqual(r["expected"], ["SCAN_BURST"])
            self.assertEqual(r["out_of_scope_rules"], ["AOF_USER_AGENT", "WEB_SHELL_DROP"])
            self.assertEqual(r["tp_rules"], ["SCAN_BURST"])
            self.assertEqual(r["fn_rules"], [])
            self.assertEqual(r["fp_rules"], [])
            self.assertEqual(r["detected"], ["SCAN_BURST"])

    def test_active_layer_rule_in_negative_scenario_is_still_false_positive(self):
        # Negative control scenario: nothing expected, but a behavioural rule fires.
        with tempfile.TemporaryDirectory() as td:
            sc = make_scenario(
                Path(td),
                "S_negative",
                gt("S_negative", expected=[], forbidden=["SCAN_BURST"], first_mal=None),
                [{"rule": "SCAN_BURST", "ts": 2000.0}],
            )
            # behavioural-only ablation: SCAN_BURST is in the active layer, so it is a FP + forbidden hit
            r_beh = evaluate_scenario(sc, layer_filter=set(BEHAVIOURAL_RULES))
            self.assertEqual(r_beh["expected"], [])
            self.assertEqual(r_beh["out_of_scope_rules"], [])
            self.assertEqual(r_beh["detected"], ["SCAN_BURST"])
            self.assertEqual(r_beh["fp_rules"], ["SCAN_BURST"])
            self.assertEqual(r_beh["fn_rules"], [])
            self.assertEqual(r_beh["forbidden_hit"], ["SCAN_BURST"])
            # combined evaluation reports the same
            r_all = evaluate_scenario(sc)
            self.assertEqual(r_all["fp_rules"], ["SCAN_BURST"])
            self.assertEqual(r_all["forbidden_hit"], ["SCAN_BURST"])
            # signature-only ablation excludes the behavioural rule from its detections entirely
            r_sig = evaluate_scenario(sc, layer_filter=set(SIGNATURE_RULES))
            self.assertEqual(r_sig["detected"], [])
            self.assertEqual(r_sig["fp_rules"], [])
            self.assertEqual(r_sig["forbidden_hit"], [])


class AggregateTests(unittest.TestCase):
    def test_precision_recall_f1_hand_computed(self):
        rows = [
            {"tp_rules": ["AOF_USER_AGENT", "SCAN_BURST"], "fn_rules": ["WEB_SHELL_DROP"], "fp_rules": ["C2_OUTBOUND"], "forbidden_hit": ["C2_OUTBOUND"]},
            {"tp_rules": ["PERSISTENCE"], "fn_rules": ["TOOL_CHAIN"], "fp_rules": [], "forbidden_hit": []},
        ]
        # tp=3, fn=2, fp=1 -> precision=3/4=0.75, recall=3/5=0.6, f1=2*0.75*0.6/1.35=0.6666.. -> 0.667
        self.assertEqual(
            aggregate(rows),
            {
                "scenarios": 2,
                "scenarios_fully_detected": 0,
                "tp_rules": 3,
                "fn_rules": 2,
                "fp_rules": 1,
                "precision": 0.75,
                "recall": 0.6,
                "f1": 0.667,
                "forbidden_hits": 1,
            },
        )

    def test_scenarios_fully_detected_count(self):
        rows = [
            {"tp_rules": ["A", "B"], "fn_rules": [], "fp_rules": [], "forbidden_hit": []},
            {"tp_rules": [], "fn_rules": [], "fp_rules": [], "forbidden_hit": []},
            {"tp_rules": ["C"], "fn_rules": [], "fp_rules": ["D"], "forbidden_hit": []},
        ]
        # tp=3, fn=0, fp=1 -> precision=0.75, recall=1.0, f1=1.5/1.75=0.857142.. -> 0.857
        r = aggregate(rows)
        self.assertEqual(r["scenarios"], 3)
        self.assertEqual(r["scenarios_fully_detected"], 2)
        self.assertEqual(r["tp_rules"], 3)
        self.assertEqual(r["fn_rules"], 0)
        self.assertEqual(r["fp_rules"], 1)
        self.assertEqual(r["precision"], 0.75)
        self.assertEqual(r["recall"], 1.0)
        self.assertEqual(r["f1"], 0.857)
        self.assertEqual(r["forbidden_hits"], 0)

    def test_zero_division_returns_zero(self):
        self.assertEqual(
            aggregate([]),
            {
                "scenarios": 0,
                "scenarios_fully_detected": 0,
                "tp_rules": 0,
                "fn_rules": 0,
                "fp_rules": 0,
                "precision": 0.0,
                "recall": 0.0,
                "f1": 0.0,
                "forbidden_hits": 0,
            },
        )
        one = aggregate([{"tp_rules": [], "fn_rules": [], "fp_rules": [], "forbidden_hit": []}])
        self.assertEqual(one["scenarios"], 1)
        self.assertEqual(one["scenarios_fully_detected"], 1)
        self.assertEqual((one["precision"], one["recall"], one["f1"]), (0.0, 0.0, 0.0))

    def test_precision_only_division(self):
        # tp=1, fp=3, fn=0 -> precision=0.25, recall=1.0, f1=2*0.25*1/1.25=0.4
        r = aggregate([{"tp_rules": ["A"], "fn_rules": [], "fp_rules": ["B", "C", "D"], "forbidden_hit": []}])
        self.assertEqual((r["precision"], r["recall"], r["f1"]), (0.25, 1.0, 0.4))


class RunEndToEndTests(unittest.TestCase):
    def test_run_writes_evaluation_json_with_ablation(self):
        with tempfile.TemporaryDirectory() as td:
            ev_root = Path(td) / "evidence"
            ev_root.mkdir()
            # signature scenario: one signature rule + one behavioural rule expected
            make_scenario(
                ev_root,
                "sc_sig",
                gt("sc_sig", expected=["AOF_USER_AGENT", "SCAN_BURST"], first_mal=1000.0, notes="sig"),
                [{"rule": "AOF_USER_AGENT", "ts": 1001.0}, {"rule": "SCAN_BURST", "ts": 1002.0}],
            )
            # negative control scenario in which a behavioural rule fires (FP + forbidden)
            make_scenario(
                ev_root,
                "sc_neg",
                gt("sc_neg", expected=[], forbidden=["SCAN_BURST"], first_mal=None, notes="neg"),
                [{"rule": "SCAN_BURST", "ts": 2000.0}],
            )
            # non-scenario file and directory must be ignored
            (ev_root / "README.txt").write_text("not a scenario\n", encoding="utf-8")
            (ev_root / "charts").mkdir()
            (ev_root / "charts" / "note.txt").write_text("ignored\n", encoding="utf-8")

            out_path = Path(td) / "out" / "nested" / "evaluation.json"
            res = run(ev_root, out_path)
            self.assertTrue(out_path.is_file())
            on_disk = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(on_disk, res)
            self.assertEqual(set(res.keys()), {"per_scenario", "combined", "ablation"})

            self.assertEqual([r["scenario"] for r in res["per_scenario"]], ["sc_neg", "sc_sig"])
            sig_row = next(r for r in res["per_scenario"] if r["scenario"] == "sc_sig")
            self.assertEqual(sig_row["tp_rules"], ["AOF_USER_AGENT", "SCAN_BURST"])
            self.assertEqual(sig_row["fn_rules"], [])
            self.assertEqual(sig_row["fp_rules"], [])
            self.assertEqual(sig_row["time_to_detect_s"], {"AOF_USER_AGENT": 1.0, "SCAN_BURST": 2.0})
            neg_row = next(r for r in res["per_scenario"] if r["scenario"] == "sc_neg")
            self.assertEqual(neg_row["fp_rules"], ["SCAN_BURST"])
            self.assertEqual(neg_row["forbidden_hit"], ["SCAN_BURST"])

            # combined: tp=2, fn=0, fp=1 -> precision=0.667, recall=1.0, f1=0.8, fully=1, forbidden=1
            self.assertEqual(
                res["combined"],
                {
                    "scenarios": 2,
                    "scenarios_fully_detected": 1,
                    "tp_rules": 2,
                    "fn_rules": 0,
                    "fp_rules": 1,
                    "precision": 0.667,
                    "recall": 1.0,
                    "f1": 0.8,
                    "forbidden_hits": 1,
                },
            )

            self.assertEqual(set(res["ablation"].keys()), {"signature_only", "behavioural_only", "combined"})
            # signature_only: SCAN_BURST alerts are filtered out, AOF_USER_AGENT is tp, no FP/FN
            self.assertEqual(
                res["ablation"]["signature_only"],
                {
                    "scenarios": 2,
                    "scenarios_fully_detected": 2,
                    "tp_rules": 1,
                    "fn_rules": 0,
                    "fp_rules": 0,
                    "precision": 1.0,
                    "recall": 1.0,
                    "f1": 1.0,
                    "forbidden_hits": 0,
                },
            )
            # behavioural_only: SCAN_BURST is tp in sc_sig and FP in sc_neg
            self.assertEqual(
                res["ablation"]["behavioural_only"],
                {
                    "scenarios": 2,
                    "scenarios_fully_detected": 1,
                    "tp_rules": 1,
                    "fn_rules": 0,
                    "fp_rules": 1,
                    "precision": 0.5,
                    "recall": 1.0,
                    "f1": 0.667,
                    "forbidden_hits": 1,
                },
            )
            self.assertEqual(res["ablation"]["combined"], res["combined"])


if __name__ == "__main__":
    unittest.main()
