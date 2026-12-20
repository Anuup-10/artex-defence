"""Unit tests for engine.report (stdlib unittest)."""
from __future__ import annotations

import csv
import hashlib
import html
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.correlate import correlate
from engine.models import Event, Finding
from engine.report import LIMITATIONS, _csv_safe, write_outputs

T0 = 1797760800.0  # 2026-12-20T10:00:00Z
GENERATED_FILES = {"alerts.json", "incidents.json", "summary.json", "timeline.csv", "iocs.csv", "report.html"}


class CsvSafeTests(unittest.TestCase):
    def test_formula_prefixes_are_neutralised(self):
        for s in ("=SUM(A1:A2)", "=cmd|'/C calc'!A0", "+1+1", "-2+3", "@SUM(1,2)", "\tfoo", "\rbar"):
            self.assertEqual(_csv_safe(s), "'" + s, repr(s))

    def test_normal_and_empty_values_unchanged(self):
        for s in ("", "abc", "10.0.0.5", "1+1", " a=1", "user@example.com", "'already"):
            self.assertEqual(_csv_safe(s), s, repr(s))

    def test_non_string_is_stringified(self):
        self.assertEqual(_csv_safe(123), "123")
        self.assertEqual(_csv_safe(-5), "'-5")


class WriteOutputsTests(unittest.TestCase):
    def _findings_and_incidents(self):
        """One malicious finding with an HTML payload in its summary; one incident via correlate()."""
        f = Finding(
            rule="AOF_USER_AGENT",
            ts=T0,
            severity=40,
            actor="10.0.0.5",
            summary="<script>alert(1)</script>",
            techniques=["T1595.002"],
            evidence=[
                {
                    "ts": T0,
                    "src_ip": "=HYPERLINK(\"http://evil\")",
                    "dest_ip": "10.0.0.9",
                    "host": "evil.example",
                    "url": "/search?q=1",
                    "ua": "artex-agent/0.9",
                    "cmdline": "",
                }
            ],
            layer="signature",
            key="ua|ARTEX|10.0.0.5",
            related=["10.0.0.9"],
        )
        events = [
            Event(ts=T0, source="suricata", kind="http", src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=80, url="/search?q=1", ua="artex-agent/0.9", status=200),
            Event(ts=T0 + 5, source="suricata", kind="flow", src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=80, bytes_tx=10),
        ]
        incidents = correlate([f], events)
        self.assertEqual(len(incidents), 1)
        return [f], incidents

    def test_writes_all_files_and_manifest_hashes_match_disk(self):
        with tempfile.TemporaryDirectory() as td:
            findings, incidents = self._findings_and_incidents()
            meta = {"events": 2, "scenario": "unit"}
            res = write_outputs(td, findings, incidents, [], meta)
            out = Path(td)
            expected_all = GENERATED_FILES | {"manifest.json"}
            self.assertEqual({p.name for p in out.iterdir()}, expected_all)

            manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest, res["manifest"])
            self.assertEqual(manifest["meta"], meta)
            self.assertEqual(manifest["limitations"], LIMITATIONS)
            self.assertRegex(manifest["generated_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertEqual({a["file"] for a in manifest["artifacts"]}, GENERATED_FILES)
            for art in manifest["artifacts"]:
                data = (out / art["file"]).read_bytes()
                self.assertEqual(art["bytes"], len(data), art["file"])
                self.assertEqual(art["sha256"], hashlib.sha256(data).hexdigest(), art["file"])

            alerts = json.loads((out / "alerts.json").read_text(encoding="utf-8"))
            self.assertEqual(alerts, [f.to_dict() for f in findings])
            self.assertEqual(json.loads((out / "incidents.json").read_text(encoding="utf-8")), incidents)
            summary_doc = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary_doc["meta"], meta)
            self.assertEqual(summary_doc["limitations"], LIMITATIONS)
            self.assertEqual(summary_doc["summary"]["findings"], 1)
            self.assertEqual(summary_doc["summary"]["incidents"], 1)
            self.assertEqual(summary_doc["summary"]["by_rule"], {"AOF_USER_AGENT": 1})
            self.assertEqual(summary_doc["summary"]["by_layer"], {"signature": 1})

    def test_report_html_contains_limitations_and_escapes_payload(self):
        with tempfile.TemporaryDirectory() as td:
            findings, incidents = self._findings_and_incidents()
            write_outputs(td, findings, incidents, [], {"events": 2})
            doc = (Path(td) / "report.html").read_text(encoding="utf-8")
            self.assertIn("<h2>Limitations</h2>", doc)
            for lim in LIMITATIONS:
                self.assertIn(html.escape(lim), doc)
            self.assertIn(html.escape("<script>alert(1)</script>"), doc)
            self.assertNotIn("<script>", doc)
            self.assertNotIn("<script>alert(1)</script>", doc)
            self.assertIn("AOF_USER_AGENT", doc)
            self.assertIn(incidents[0]["incident_id"], doc)
            self.assertIn(incidents[0]["title"], doc)
            # values from evidence rows that make it into the timeline are escaped too
            self.assertNotIn("<script", doc.lower())

    def test_iocs_csv_injection_safe_and_hashed(self):
        with tempfile.TemporaryDirectory() as td:
            findings, incidents = self._findings_and_incidents()
            write_outputs(td, findings, incidents, [], {})
            with (Path(td) / "iocs.csv").open(newline="", encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows[0], ["type", "value", "sha256", "first_seen_utc", "incident_id", "rule"])
            by_type = {r[0]: r for r in rows[1:]}
            self.assertEqual(set(by_type), {"ip", "domain", "url", "ua"})
            # the '='-prefixed IP value is neutralised with a leading apostrophe
            evil = by_type["ip"]
            self.assertEqual(evil[1], "'=HYPERLINK(\"http://evil\")")
            # sha256 is computed over the raw value, not the CSV-escaped one
            self.assertEqual(evil[2], hashlib.sha256("=HYPERLINK(\"http://evil\")".encode()).hexdigest())
            self.assertEqual(evil[3], "2026-12-20 10:00:00 UTC")
            self.assertEqual(evil[4], incidents[0]["incident_id"])
            self.assertEqual(evil[5], "AOF_USER_AGENT")
            for r in rows[1:]:
                self.assertRegex(r[2], r"^[0-9a-f]{64}$")
            self.assertEqual(by_type["domain"][2], hashlib.sha256(b"evil.example").hexdigest())
            self.assertEqual(by_type["ua"][2], hashlib.sha256(b"artex-agent/0.9").hexdigest())

    def test_timeline_csv_rows_and_injection_safety(self):
        with tempfile.TemporaryDirectory() as td:
            findings, incidents = self._findings_and_incidents()
            write_outputs(td, findings, incidents, [], {})
            with (Path(td) / "timeline.csv").open(newline="", encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows[0], ["incident_id", "time_utc", "source", "kind", "src", "dst", "detail"])
            self.assertGreaterEqual(len(rows) - 1, 2)
            self.assertTrue(all(r[0] == incidents[0]["incident_id"] for r in rows[1:]))

    def test_incident_with_minimal_dict_is_supported(self):
        # A hand-built incident dict (matching what _render_html / CSV writers read) also works.
        with tempfile.TemporaryDirectory() as td:
            inc = {
                "incident_id": "INC-20261220T100000Z-abcdef",
                "timeline": [
                    {"time": "2026-12-20T10:00:00Z", "source": "=cmd", "kind": "flow", "src": "@src", "dst": "10.0.0.9:80", "detail": "+detail"},
                ],
                "findings": [
                    {
                        "ts": T0,
                        "rule": "SCAN_BURST",
                        "layer": "behavioural",
                        "severity": 30,
                        "actor": "10.0.0.5",
                        "summary": "scan",
                        "evidence": [{"ts": T0, "src_ip": "10.0.0.5"}],
                    }
                ],
                "severity": "MEDIUM",
                "score": 30,
                "title": "High-velocity scanning from 10.0.0.5",
                "start_iso": "2026-12-20T10:00:00Z",
                "end_iso": "2026-12-20T10:00:05Z",
                "duration_s": 5.0,
                "actors": ["10.0.0.5"],
                "related": [],
                "techniques": ["T1046"],
            }
            write_outputs(td, [], [inc], [], {})
            doc = (Path(td) / "report.html").read_text(encoding="utf-8")
            self.assertIn("INC-20261220T100000Z-abcdef", doc)
            self.assertIn("MEDIUM 30", doc)
            with (Path(td) / "timeline.csv").open(newline="", encoding="utf-8") as fh:
                rows = list(csv.reader(fh))
            self.assertEqual(rows[1][2:], ["'=cmd", "flow", "'@src", "10.0.0.9:80", "'+detail"])
            with (Path(td) / "iocs.csv").open(newline="", encoding="utf-8") as fh:
                ioc_rows = list(csv.reader(fh))
            self.assertEqual(ioc_rows[1][0:2], ["ip", "10.0.0.5"])


if __name__ == "__main__":
    unittest.main()
