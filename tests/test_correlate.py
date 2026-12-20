"""Unit tests for engine.correlate (stdlib unittest)."""
from __future__ import annotations

import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.attck import SEVERITY
from engine.correlate import _severity_band, _title, correlate, summarise
from engine.models import Event, Finding

T0 = 1797760800.0  # 2026-12-20T10:00:00Z


def finding(rule="AOF_USER_AGENT", ts=T0, actor="10.0.0.5", related=None, techniques=None, layer="signature", severity=None, summary=None, evidence=None, key=None) -> Finding:
    return Finding(
        rule=rule,
        ts=ts,
        severity=SEVERITY.get(rule, 20) if severity is None else severity,
        actor=actor,
        summary=summary or f"{rule} finding for {actor}",
        techniques=list(techniques or []),
        evidence=list(evidence or []),
        layer=layer,
        key=key or f"{rule}|{actor}|{ts}",
        related=list(related or []),
    )


def ev(ts, src="10.0.0.5", dst="10.0.0.9", kind="flow", source="suricata", **kw) -> Event:
    return Event(ts=ts, source=source, kind=kind, src_ip=src, dest_ip=dst, **kw)


class SeverityBandTests(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(_severity_band(0), "LOW")
        self.assertEqual(_severity_band(34), "LOW")
        self.assertEqual(_severity_band(35), "MEDIUM")
        self.assertEqual(_severity_band(59), "MEDIUM")
        self.assertEqual(_severity_band(60), "HIGH")
        self.assertEqual(_severity_band(84), "HIGH")
        self.assertEqual(_severity_band(85), "CRITICAL")
        self.assertEqual(_severity_band(100), "CRITICAL")


class CorrelateTests(unittest.TestCase):
    def test_empty_returns_empty(self):
        self.assertEqual(correlate([]), [])
        self.assertEqual(correlate([], [ev(T0)]), [])

    def test_shared_actor_within_window_clusters(self):
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5"),
            finding("SCAN_BURST", T0 + 10, "10.0.0.5", layer="behavioural"),
        ]
        incs = correlate(fs)
        self.assertEqual(len(incs), 1)
        inc = incs[0]
        self.assertEqual(inc["rules"], ["AOF_USER_AGENT", "SCAN_BURST"])
        self.assertEqual(inc["actors"], ["10.0.0.5"])
        self.assertEqual(inc["start"], T0)
        self.assertEqual(inc["end"], T0 + 10)
        self.assertEqual(inc["duration_s"], 10.0)
        self.assertEqual(len(inc["findings"]), 2)
        # start/end sorted by (ts, rule) even when input is out of order
        self.assertEqual([f["rule"] for f in inc["findings"]], ["AOF_USER_AGENT", "SCAN_BURST"])

    def test_findings_beyond_window_stay_separate(self):
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5"),
            finding("SCAN_BURST", T0 + 301, "10.0.0.5", layer="behavioural"),
        ]
        incs = correlate(fs)
        self.assertEqual(len(incs), 2)
        self.assertEqual({tuple(i["rules"]) for i in incs}, {("AOF_USER_AGENT",), ("SCAN_BURST",)})

    def test_window_boundary_is_inclusive(self):
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5"),
            finding("SCAN_BURST", T0 + 300, "10.0.0.5", layer="behavioural"),
        ]
        self.assertEqual(len(correlate(fs)), 1)

    def test_custom_window(self):
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5"),
            finding("SCAN_BURST", T0 + 30, "10.0.0.5", layer="behavioural"),
        ]
        self.assertEqual(len(correlate(fs, window_s=60.0)), 1)
        self.assertEqual(len(correlate(fs, window_s=10.0)), 2)

    def test_different_actors_do_not_cluster(self):
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5"),
            finding("SCAN_BURST", T0 + 1, "10.0.0.6", layer="behavioural"),
        ]
        self.assertEqual(len(correlate(fs)), 2)

    def test_related_indicator_links_endpoint_and_network_findings(self):
        # Endpoint finding attributed to host "kali-lab" referencing source IP 127.0.0.1;
        # network finding attributed to actor 127.0.0.1. They share no actor but the related IP links them.
        endpoint = finding("WEB_SHELL_DROP", T0, "kali-lab", related=["127.0.0.1"], layer="signature")
        network = finding("C2_OUTBOUND", T0 + 5, "127.0.0.1", layer="behavioural")
        for order in ([endpoint, network], [network, endpoint]):
            incs = correlate(order)
            self.assertEqual(len(incs), 1)
            self.assertEqual(incs[0]["rules"], ["C2_OUTBOUND", "WEB_SHELL_DROP"])
            self.assertEqual(incs[0]["actors"], ["127.0.0.1", "kali-lab"])
            self.assertEqual(incs[0]["related"], ["127.0.0.1"])

    def test_related_link_respects_window(self):
        endpoint = finding("WEB_SHELL_DROP", T0, "kali-lab", related=["127.0.0.1"])
        network = finding("C2_OUTBOUND", T0 + 301, "127.0.0.1", layer="behavioural")
        self.assertEqual(len(correlate([endpoint, network])), 2)

    def test_score_is_sum_of_distinct_rule_severities_capped_at_100(self):
        # AOF_USER_AGENT 40 + SCAN_BURST 30 = 70
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5"),
            finding("AOF_USER_AGENT", T0 + 1, "10.0.0.5", key="dup"),
            finding("SCAN_BURST", T0 + 2, "10.0.0.5", layer="behavioural"),
            finding("SCAN_BURST", T0 + 3, "10.0.0.5", layer="behavioural", key="dup"),
        ]
        inc = correlate(fs)[0]
        self.assertEqual(inc["score"], 70)
        self.assertEqual(inc["severity"], "HIGH")
        self.assertEqual(len(inc["findings"]), 4)

        # WEB_SHELL_DROP 80 + TOOL_CHAIN 90 = 170 -> capped at 100, CRITICAL
        fs2 = [
            finding("WEB_SHELL_DROP", T0, "10.0.0.5", layer="signature"),
            finding("TOOL_CHAIN", T0 + 1, "10.0.0.5", layer="behavioural"),
        ]
        inc2 = correlate(fs2)[0]
        self.assertEqual(inc2["score"], 100)
        self.assertEqual(inc2["severity"], "CRITICAL")

        # unknown rule falls back to severity 20
        inc3 = correlate([finding("UNKNOWN_RULE", T0, "10.0.0.5", severity=20)])[0]
        self.assertEqual(inc3["score"], 20)
        self.assertEqual(inc3["severity"], "LOW")

    def test_incident_id_format_and_actor_hash(self):
        inc = correlate([finding("AOF_USER_AGENT", T0, "10.0.0.5")])[0]
        self.assertEqual(inc["incident_id"], "INC-20261220T100000Z-054641")
        self.assertRegex(inc["incident_id"], r"^INC-\d{8}T\d{6}Z-[0-9a-f]{6}$")
        self.assertEqual(inc["incident_id"].split("-")[-1], hashlib.sha256(b"10.0.0.5").hexdigest()[:6])
        self.assertEqual(inc["start_iso"], "2026-12-20T10:00:00Z")

        # the hash is of the first finding's actor (earliest ts)
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5"),
            finding("SCAN_BURST", T0 + 1, "10.0.0.5", layer="behavioural"),
        ]
        self.assertEqual(correlate(fs)[0]["incident_id"], inc["incident_id"])

    def test_incidents_sorted_by_score_desc_then_start_asc(self):
        # low score, early start
        low = [finding("SCAN_BURST", T0, "10.0.0.6", layer="behavioural")]  # 30
        # high score, late start
        high = [finding("TOOL_CHAIN", T0 + 100, "10.0.0.7", layer="behavioural")]  # 90
        # same score as low, earlier start
        low_early = [finding("SCAN_BURST", T0 - 50, "10.0.0.8", layer="behavioural")]  # 30
        incs = correlate(low + high + low_early)
        self.assertEqual([i["score"] for i in incs], [90, 30, 30])
        self.assertEqual([i["start"] for i in incs], [T0 + 100, T0 - 50, T0])

    def test_techniques_and_layers_are_unioned(self):
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5", techniques=["T1595.002"]),
            finding("SCAN_BURST", T0 + 1, "10.0.0.5", techniques=["T1046", "T1595.002"], layer="behavioural"),
        ]
        inc = correlate(fs)[0]
        self.assertEqual(inc["techniques"], ["T1046", "T1595.002"])

    def test_empty_actor_incident(self):
        inc = correlate([finding("SCAN_BURST", T0, "", layer="behavioural")])[0]
        self.assertEqual(inc["actors"], [])
        self.assertEqual(inc["incident_id"].split("-")[-1], hashlib.sha256(b"unknown").hexdigest()[:6])
        self.assertIn("unknown", inc["title"])


class TitleTests(unittest.TestCase):
    def test_title_heuristics(self):
        who = ["10.0.0.5"]
        cases = [
            (["TOOL_CHAIN", "WEB_SHELL_DROP"], "Agentic intrusion chain from 10.0.0.5: scan, exploit, web shell and outbound C2"),
            (["TOOL_CHAIN", "WEBSHELL_CHILD_PROCESS"], "Agentic intrusion chain from 10.0.0.5: scan, exploit, web shell and outbound C2"),
            (["WEB_SHELL_DROP"], "Web shell activity attributed to 10.0.0.5"),
            (["WEBSHELL_CHILD_PROCESS"], "Web shell activity attributed to 10.0.0.5"),
            (["SCAN_BURST", "AOF_USER_AGENT"], "ARTEX-class agentic scanning from 10.0.0.5"),
            (["SCAN_BURST"], "High-velocity scanning from 10.0.0.5"),
            (["CREDENTIAL_BURST"], "Credential spraying from 10.0.0.5"),
            (["C2_OUTBOUND"], "Suspicious outbound command-and-control traffic from 10.0.0.5"),
            (["AOF_USER_AGENT"], "Detection cluster for 10.0.0.5"),
            ([], "Detection cluster for 10.0.0.5"),
        ]
        for rules, expected in cases:
            self.assertEqual(_title(rules, who), expected, rules)

    def test_title_priority_order(self):
        # TOOL_CHAIN + WEB_SHELL_DROP beats WEB_SHELL_DROP alone even with other rules present
        self.assertTrue(_title(["TOOL_CHAIN", "WEB_SHELL_DROP", "SCAN_BURST"], ["a"]).startswith("Agentic intrusion chain"))
        # SCAN_BURST + AOF_USER_AGENT beats SCAN_BURST alone
        self.assertTrue(_title(["SCAN_BURST", "AOF_USER_AGENT"], ["a"]).startswith("ARTEX-class"))
        # CREDENTIAL_BURST beats C2_OUTBOUND
        self.assertTrue(_title(["C2_OUTBOUND", "CREDENTIAL_BURST"], ["a"]).startswith("Credential spraying"))
        # no actors -> unknown
        self.assertEqual(_title(["AOF_USER_AGENT"], []), "Detection cluster for unknown")

    def test_correlate_uses_title(self):
        fs = [
            finding("SCAN_BURST", T0, "10.0.0.5", layer="behavioural"),
            finding("AOF_USER_AGENT", T0 + 1, "10.0.0.5"),
        ]
        self.assertEqual(correlate(fs)[0]["title"], "ARTEX-class agentic scanning from 10.0.0.5")


class TimelineTests(unittest.TestCase):
    def test_timeline_includes_matching_events_and_sorts(self):
        fs = [finding("SCAN_BURST", T0 + 10, "10.0.0.5", related=["10.0.0.9"], layer="behavioural")]
        events = [
            ev(T0 + 12, src="10.0.0.5", dst="10.0.0.9", kind="flow", dest_port=80, bytes_tx=5),
            ev(T0 + 9, src="10.0.0.5", dst="10.0.0.9", kind="http", url="/a", status=200, dest_port=80),
            ev(T0 + 11, src="10.0.0.9", dst="10.0.0.5", kind="flow", dest_port=4444),  # dest matches actor
            ev(T0 + 11.5, src="10.9.9.9", dst="10.8.8.8", kind="flow"),  # unrelated
            ev(T0 - 61, src="10.0.0.5", dst="10.0.0.9", kind="flow"),  # before start-60
            ev(T0 + 10 + 61, src="10.0.0.5", dst="10.0.0.9", kind="flow"),  # after end+60
        ]
        inc = correlate(fs, events)[0]
        tl = inc["timeline"]
        self.assertEqual([r["ts"] for r in tl], [T0 + 9, T0 + 11, T0 + 12])
        self.assertTrue(all(set(r) == {"ts", "time", "source", "kind", "src", "dst", "detail"} for r in tl))
        # row content
        self.assertEqual(tl[0]["time"], "2026-12-20T10:00:09Z")
        self.assertEqual(tl[0]["kind"], "http")
        self.assertEqual(tl[0]["src"], "10.0.0.5")
        self.assertEqual(tl[0]["dst"], "10.0.0.9:80")
        self.assertEqual(tl[0]["detail"], "/a")
        self.assertEqual(tl[1]["src"], "10.0.0.9")
        self.assertEqual(tl[1]["dst"], "10.0.0.5:4444")

    def test_timeline_window_boundaries_inclusive(self):
        fs = [finding("SCAN_BURST", T0, "10.0.0.5", layer="behavioural")]
        events = [
            ev(T0 - 60, src="10.0.0.5"),
            ev(T0 + 60, src="10.0.0.5"),
            ev(T0 - 60.001, src="10.0.0.5"),
            ev(T0 + 60.001, src="10.0.0.5"),
        ]
        tl = correlate(fs, events)[0]["timeline"]
        self.assertEqual([r["ts"] for r in tl], [T0 - 60, T0 + 60])

    def test_timeline_capped_at_500_and_sorted(self):
        fs = [finding("SCAN_BURST", T0, "10.0.0.5", layer="behavioural")]
        # 600 events within [start-60, end+60], fed in reverse order
        events = [ev(T0 - 50 + i * 0.1, src="10.0.0.5") for i in reversed(range(600))]
        tl = correlate(fs, events)[0]["timeline"]
        self.assertEqual(len(tl), 500)
        self.assertEqual([r["ts"] for r in tl], sorted(r["ts"] for r in tl))
        # the earliest 500 are retained
        self.assertAlmostEqual(tl[0]["ts"], T0 - 50)
        self.assertAlmostEqual(tl[-1]["ts"], T0 - 50 + 499 * 0.1)

    def test_no_events_means_empty_timeline(self):
        inc = correlate([finding("SCAN_BURST", T0, "10.0.0.5", layer="behavioural")])[0]
        self.assertEqual(inc["timeline"], [])
        inc2 = correlate([finding("SCAN_BURST", T0, "10.0.0.5", layer="behavioural")], [])[0]
        self.assertEqual(inc2["timeline"], [])

    def test_timeline_matches_hostname(self):
        fs = [finding("WEB_SHELL_DROP", T0, "kali-lab", layer="signature")]
        events = [
            Event(ts=T0 + 1, source="sysmon", kind="process", hostname="kali-lab", image="/bin/sh", cmdline="sh -c id"),
            Event(ts=T0 + 2, source="sysmon", kind="process", hostname="other-host", image="/bin/sh", cmdline="sh -c id"),
        ]
        tl = correlate(fs, events)[0]["timeline"]
        self.assertEqual(len(tl), 1)
        self.assertEqual(tl[0]["src"], "kali-lab")
        self.assertEqual(tl[0]["detail"], "sh -c id")


class SummariseTests(unittest.TestCase):
    def test_counts_by_rule_layer_technique(self):
        fs = [
            finding("AOF_USER_AGENT", T0, "10.0.0.5", techniques=["T1595.002"], layer="signature"),
            finding("AOF_USER_AGENT", T0 + 1, "10.0.0.6", techniques=["T1595.002"], layer="signature", key="k2"),
            finding("SCAN_BURST", T0 + 2, "10.0.0.5", techniques=["T1046", "T1595.002"], layer="behavioural"),
        ]
        incs = correlate(fs)
        s = summarise(fs, incs)
        self.assertEqual(s["findings"], 3)
        self.assertEqual(s["incidents"], len(incs))
        self.assertEqual(s["by_rule"], {"AOF_USER_AGENT": 2, "SCAN_BURST": 1})
        self.assertEqual(s["by_layer"], {"behavioural": 1, "signature": 2})
        self.assertEqual(
            s["by_technique"],
            {
                "T1046": {"count": 1, "name": "Network Service Discovery"},
                "T1595.002": {"count": 3, "name": "Active Scanning: Vulnerability Scanning"},
            },
        )

    def test_empty_summary(self):
        self.assertEqual(
            summarise([], []),
            {"findings": 0, "incidents": 0, "by_rule": {}, "by_layer": {}, "by_technique": {}},
        )

    def test_unknown_technique_falls_back_to_id(self):
        fs = [finding("SCAN_BURST", T0, "10.0.0.5", techniques=["T9999"], layer="behavioural")]
        s = summarise(fs, correlate(fs))
        self.assertEqual(s["by_technique"], {"T9999": {"count": 1, "name": "T9999"}})


if __name__ == "__main__":
    unittest.main()
