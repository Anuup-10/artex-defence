"""Regression tests for the priority code-review fixes (CR-01..CR-08, CR-14..CR-31 where fixed)."""
from __future__ import annotations

import csv
import inspect
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.behaviour import DEFAULTS, detect_behaviour
from engine.models import Event, Finding
from engine.report import write_outputs
from mock_agent import agent, c2_listener


class FixReportTests(unittest.TestCase):
    def test_ioc_first_seen_is_earliest_across_incidents(self):
        # CR-07: the same IOC appears in a later-listed incident with an earlier timestamp
        t_early, t_late = 1797760800.0, 1797760900.0  # 2026-12-20T10:00:00Z / 10:01:40Z
        f_late = Finding(
            rule="SCAN_BURST", ts=t_late, severity=30, actor="10.0.0.5", summary="late",
            evidence=[{"ts": t_late, "src_ip": "10.0.0.5", "dest_ip": "10.0.0.9"}], layer="behavioural",
            key="scan|10.0.0.5", related=["10.0.0.9"],
        )
        f_early = Finding(
            rule="AOF_USER_AGENT", ts=t_early, severity=40, actor="10.0.0.5", summary="early",
            evidence=[{"ts": t_early, "src_ip": "10.0.0.5", "dest_ip": "10.0.0.9"}], layer="signature",
            key="ua|ARTEX|10.0.0.5", related=["10.0.0.9"],
        )
        inc_late = {"incident_id": "INC-B", "timeline": [], "findings": [f_late.to_dict()], "severity": "LOW", "score": 30,
                    "title": "t", "start_iso": "s", "end_iso": "e", "duration_s": 0.0, "actors": ["10.0.0.5"], "related": ["10.0.0.9"], "techniques": []}
        inc_early = {"incident_id": "INC-A", "timeline": [], "findings": [f_early.to_dict()], "severity": "LOW", "score": 40,
                     "title": "t", "start_iso": "s", "end_iso": "e", "duration_s": 0.0, "actors": ["10.0.0.5"], "related": ["10.0.0.9"], "techniques": []}
        with tempfile.TemporaryDirectory() as td:
            write_outputs(td, [f_late, f_early], [inc_late, inc_early], [], {})
            with (Path(td) / "iocs.csv").open(newline="", encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            by_val = {(r[0], r[1]): r for r in rows[1:]}
            for key in (("ip", "10.0.0.5"), ("ip", "10.0.0.9")):
                self.assertEqual(by_val[key][3], "2026-12-20 10:00:00 UTC", key)
                self.assertEqual(by_val[key][4], "INC-A")

    def test_html_renders_all_timeline_rows(self):
        # CR-08: the HTML timeline must not silently truncate at 200 rows
        timeline = [{"time": f"2026-12-20T10:00:{i % 60:02d}Z", "source": "suricata", "kind": "flow",
                     "src": "10.0.0.5", "dst": "10.0.0.9:80", "detail": f"row-{i}"} for i in range(260)]
        inc = {"incident_id": "INC-1", "timeline": timeline,
               "findings": [{"ts": 1000.0, "rule": "SCAN_BURST", "layer": "behavioural", "severity": 30,
                             "actor": "10.0.0.5", "summary": "scan", "evidence": []}],
               "severity": "LOW", "score": 30, "title": "t", "start_iso": "s", "end_iso": "e",
               "duration_s": 0.0, "actors": ["10.0.0.5"], "related": [], "techniques": []}
        with tempfile.TemporaryDirectory() as td:
            write_outputs(td, [], [inc], [], {})
            doc = (Path(td) / "report.html").read_text(encoding="utf-8")
        self.assertIn("Timeline (260 events)", doc)
        self.assertIn("row-0", doc)
        self.assertIn("row-259", doc)


class FixBehaviourConfigTests(unittest.TestCase):
    def test_dead_tunables_removed_and_error_ratio_default(self):
        # CR-01
        self.assertNotIn("c2_min_ports", DEFAULTS)
        self.assertNotIn("c2_min_duration_s", DEFAULTS)
        self.assertEqual(DEFAULTS["http_error_ratio"], 0.3)


class FixTargetValidationTests(unittest.TestCase):
    def test_valid_targets(self):
        for t in ("127.0.0.1", "10.0.0.5", "192.168.56.1", "172.16.0.1", "::1"):
            self.assertEqual(agent.validate_target(t), t)

    def test_rejected_targets(self):
        for t in ("8.8.8.8", "example.com", "1.1.1.1", "", "localhost", "0.0.0.0"):
            with self.assertRaises(SystemExit):
                agent.validate_target(t)


class FixC2ListenerTests(unittest.TestCase):
    def test_default_bind_is_loopback(self):
        # CR-19: the standalone stub must not bind all interfaces by default
        sig = inspect.signature(c2_listener.serve)
        self.assertEqual(sig.parameters["bind_host"].default, "127.0.0.1")


class FixRunResultsMergeTests(unittest.TestCase):
    def test_subset_run_merges_into_existing_results(self):
        # CR-21: a --scenarios subset run must not wipe the other scenarios from run_results.json
        from scripts.run_scenarios import merge_results

        existing = [
            {"scenario": "S1_benign", "events": 144},
            {"scenario": "S4_spoofed_ua", "events": 100},
            {"scenario": "S6_full_chain", "events": 137},
        ]
        new = [{"scenario": "S4_spoofed_ua", "events": 108}]
        merged = merge_results(existing, new)
        self.assertEqual([r["scenario"] for r in merged], ["S1_benign", "S4_spoofed_ua", "S6_full_chain"])
        self.assertEqual(merged[1]["events"], 108)  # new result replaces the old one for that scenario
        self.assertEqual(merged[0]["events"], 144)  # untouched scenarios survive


class FixSigmaIdTests(unittest.TestCase):
    def test_sigma_ids_are_valid_uuids(self):
        # CR-24
        import re
        from engine.sigma_export import SIGMA_RULES

        uuid_re = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        for name, content in SIGMA_RULES.items():
            m = re.search(r"(?m)^id:\s*(\S+)\s*$", content)
            self.assertIsNotNone(m, name)
            self.assertRegex(m.group(1), uuid_re, name)


if __name__ == "__main__":
    unittest.main()
