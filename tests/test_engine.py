"""Unit tests for the ARTEX behavioural detection engine (stdlib unittest)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.behaviour import detect_behaviour
from engine.correlate import correlate
from engine.ingest import events_from_access_log, events_from_auth_log, events_from_suricata, events_from_sysmon, parse_ts
from engine.models import Event
from engine.report import write_outputs
from engine.signature import detect_signature


def flow(ts, src, dst, dport, syn_only=False, btx=60, brx=0):
    return Event(ts=ts, source="suricata", kind="flow", src_ip=src, dest_ip=dst, dest_port=dport, proto="TCP", syn_only=syn_only, bytes_tx=btx, bytes_rx=brx)


def http(ts, src, dst, url="/", ua="Mozilla/5.0", status=200, method="GET", dport=80):
    return Event(ts=ts, source="suricata", kind="http", src_ip=src, dest_ip=dst, dest_port=dport, url=url, ua=ua, status=status, method=method)


def proc(ts, image, cmdline, parent="C:\\Windows\\System32\\cmd.exe", hostname="WIN-LAB"):
    return Event(ts=ts, source="sysmon", kind="process", hostname=hostname, image=image, cmdline=cmdline, parent=parent)


class IngestTests(unittest.TestCase):
    def test_parse_ts_formats(self):
        self.assertEqual(parse_ts("2026-12-20T10:00:00+0000"), 1797760800.0)
        self.assertEqual(parse_ts("2026-12-20T10:00:00Z"), 1797760800.0)
        self.assertEqual(parse_ts(1797760800), 1797760800.0)

    def test_suricata_eve(self):
        lines = [
            json.dumps({"timestamp": "2026-12-20T10:00:00.000000+0000", "event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.9", "dest_port": 80, "proto": "TCP", "flow": {"bytes_toserver": 100, "bytes_toclient": 0, "pkts_toserver": 2, "pkts_toclient": 0, "state": "new"}, "tcp": {"syn": True}}),
            json.dumps({"timestamp": "2026-12-20T10:00:01.000000+0000", "event_type": "http", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.9", "dest_port": 80, "proto": "TCP", "http": {"hostname": "lab.local", "url": "/search?q=1", "http_method": "GET", "http_user_agent": "artex-agent/0.9", "status": 200, "length": 120}}),
        ]
        evs = events_from_suricata(lines)
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0].kind, "flow")
        self.assertTrue(evs[0].syn_only)
        self.assertEqual(evs[1].ua, "artex-agent/0.9")
        self.assertEqual(evs[1].host, "lab.local")

    def test_sysmon_xml(self):
        xml = """<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <Event><System><EventID>1</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:00.0000000Z"/></System>
        <EventData><Data Name="Image">C:\\Windows\\System32\\certutil.exe</Data><Data Name="CommandLine">certutil -decode in.b64 out.php</Data><Data Name="ParentImage">C:\\xampp\\apache\\bin\\httpd.exe</Data><Data Name="User">NT AUTHORITY\\SYSTEM</Data></EventData></Event>
        <Event><System><EventID>13</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:05.0000000Z"/></System>
        <EventData><Data Name="TargetObject">HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater</Data><Data Name="Details">C:\\Users\\Public\\artex.exe</Data></EventData></Event>
        </Events>"""
        evs = events_from_sysmon(xml)
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0].kind, "process")
        self.assertIn("certutil", evs[0].image)
        self.assertEqual(evs[1].kind, "registry")
        self.assertIn("CurrentVersion\\Run", evs[1].target)

    def test_access_log(self):
        line = '10.0.0.5 - - [20/Dec/2026:10:00:01 +0000] "GET /vuln/exec?cmd=id HTTP/1.1" 200 55 "-" "artex-agent/0.9"'
        evs = events_from_access_log([line])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ua, "artex-agent/0.9")
        self.assertEqual(evs[0].status, 200)

    def test_auth_log(self):
        lines = [f"Dec 20 10:00:{i:02d} kali sshd[123]: Failed password for invalid user admin from 10.0.0.5 port {4000+i} ssh2" for i in range(12)]
        evs = events_from_auth_log(lines)
        self.assertEqual(len(evs), 12)
        self.assertFalse(evs[0].success)


class SignatureTests(unittest.TestCase):
    def rules(self, events):
        return {f.rule for f in detect_signature(events)}

    def test_aof_user_agents(self):
        for ua in ("artex-agent/0.9", "artex-judge-1", "artex-enrich/1.0", "norma/0.4", "antifox-enrich/1.0", "ScopeWeaver/1.0", "CyberStrikeAI-WebShell/1.0", "HexStrike-HTTP-Framework/1.0"):
            f = detect_signature([http(1000, "10.0.0.5", "10.0.0.9", ua=ua)])
            self.assertTrue(any(x.rule == "AOF_USER_AGENT" for x in f), ua)

    def test_benign_user_agents_negative(self):
        for ua in ("Mozilla/5.0 (Windows NT 10.0)", "curl/8.5.0", "python-requests/2.31", "Googlebot/2.1"):
            self.assertEqual(self.rules([http(1000, "10.0.0.5", "10.0.0.9", ua=ua)]), set(), ua)

    def test_certutil_decode(self):
        f = detect_signature([proc(1000, "C:\\Windows\\System32\\certutil.exe", "certutil.exe -decode C:\\temp\\a.b64 C:\\inetpub\\wwwroot\\shell.aspx")])
        self.assertIn("WEB_SHELL_DROP", {x.rule for x in f})

    def test_echo_base64_to_webroot(self):
        f = detect_signature([proc(1000, "/bin/bash", "bash -c echo PD9waHAgc3lzdGVtKCk7ID8+ | base64 -d > /var/www/html/uploads/shell.php")])
        self.assertIn("WEB_SHELL_DROP", {x.rule for x in f})

    def test_certutil_hashfile_negative(self):
        f = detect_signature([proc(1000, "C:\\Windows\\System32\\certutil.exe", "certutil -hashfile C:\\temp\\a.txt SHA256")])
        self.assertNotIn("WEB_SHELL_DROP", {x.rule for x in f})

    def test_webshell_child_process(self):
        f = detect_signature([proc(1000, "/bin/sh", "sh -c id", parent="/usr/sbin/apache2")])
        self.assertIn("WEBSHELL_CHILD_PROCESS", {x.rule for x in f})

    def test_webshell_child_negative(self):
        f = detect_signature([proc(1000, "/usr/bin/python3", "python3 app.py", parent="/usr/sbin/apache2")])
        self.assertNotIn("WEBSHELL_CHILD_PROCESS", {x.rule for x in f})

    def test_encoded_powershell(self):
        f = detect_signature([proc(1000, "powershell.exe", "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA")])
        self.assertIn("ENCODED_POWERSHELL", {x.rule for x in f})
        f2 = detect_signature([proc(1000, "powershell.exe", "powershell.exe -NoProfile Get-ChildItem")])
        self.assertNotIn("ENCODED_POWERSHELL", {x.rule for x in f2})

    def test_persistence_rules(self):
        f = detect_signature([proc(1000, "sc.exe", "sc.exe create artexsvc binPath= C:\\Users\\Public\\a.exe")])
        self.assertIn("PERSISTENCE", {x.rule for x in f})
        f = detect_signature([proc(1000, "/bin/bash", "bash -c echo '* * * * * root /tmp/artex.sh' >> /etc/cron.d/artex")])
        self.assertIn("PERSISTENCE", {x.rule for x in f})
        f = detect_signature([Event(ts=1000, source="sysmon", kind="registry", hostname="WIN-LAB", target="HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", details="C:\\Users\\Public\\artex.exe")])
        self.assertIn("PERSISTENCE", {x.rule for x in f})
        f = detect_signature([proc(1000, "cmd.exe", "cmd.exe /c dir C:\\Users")])
        self.assertNotIn("PERSISTENCE", {x.rule for x in f})


class BehaviourTests(unittest.TestCase):
    def rules(self, events, **cfg):
        return {f.rule for f in detect_behaviour(events, cfg)}

    def test_scan_burst_positive(self):
        evs = [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        f = detect_behaviour(evs)
        self.assertTrue(any(x.rule == "SCAN_BURST" for x in f))

    def test_scan_burst_negative_slow(self):
        evs = [flow(1000 + i * 5.0, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(20)]
        f = detect_behaviour(evs)
        self.assertFalse(any(x.rule == "SCAN_BURST" for x in f))

    def test_scan_burst_negative_benign(self):
        evs = [flow(1000 + i * 2.0, "10.0.0.5", "10.0.0.9", 443) for i in range(6)]
        f = detect_behaviour(evs)
        self.assertFalse(any(x.rule == "SCAN_BURST" for x in f))

    def test_scan_burst_negative_http_keepalive_burst(self):
        # many flows to ONE web port are normal browsing, not a port scan
        evs = [flow(1000 + i * 0.4, "10.0.0.5", "10.0.0.9", 8080) for i in range(60)]
        f = detect_behaviour(evs)
        self.assertFalse(any(x.rule == "SCAN_BURST" for x in f))

    def test_c2_outbound(self):
        evs = [flow(1000 + i * 0.3, "10.0.0.9", "10.0.0.5", 4444, btx=20, brx=4) for i in range(3)]
        self.assertIn("C2_OUTBOUND", self.rules(evs))

    def test_c2_single_flow_negative(self):
        # one short flow to a non-standard port is a scan probe, not a beacon
        evs = [flow(1000, "10.0.0.9", "10.0.0.5", 4444, btx=20, brx=4)]
        self.assertNotIn("C2_OUTBOUND", self.rules(evs))

    def test_c2_negative_standard_port(self):
        evs = [flow(1000 + i * 0.3, "10.0.0.9", "10.0.0.5", 443, btx=20, brx=4) for i in range(3)]
        self.assertNotIn("C2_OUTBOUND", self.rules(evs))

    def test_credential_burst(self):
        evs = [Event(ts=1000 + i, source="auth", kind="logon", src_ip="10.0.0.5", user=f"user{i % 4}", success=False) for i in range(12)]
        self.assertIn("CREDENTIAL_BURST", self.rules(evs))

    def test_credential_burst_negative(self):
        evs = [Event(ts=1000 + i, source="auth", kind="logon", src_ip="10.0.0.5", user="kali", success=True) for i in range(12)]
        self.assertNotIn("CREDENTIAL_BURST", self.rules(evs))

    def test_tool_chain(self):
        evs = []
        # recon
        evs += [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        # exploit: error-heavy then 200
        for i in range(12):
            evs.append(http(1004 + i * 0.05, "10.0.0.5", "10.0.0.9", url=f"/admin/{i}.php", ua="Mozilla/5.0", status=404))
        evs.append(http(1006, "10.0.0.5", "10.0.0.9", url="/vuln/exec?cmd=id", ua="Mozilla/5.0", status=200))
        # exec: remote logon
        evs.append(Event(ts=1008, source="auth", kind="logon", src_ip="10.0.0.5", user="admin", success=True))
        f = detect_behaviour(evs)
        self.assertTrue(any(x.rule == "TOOL_CHAIN" for x in f))

    def test_tool_chain_negative(self):
        evs = [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        f = detect_behaviour(evs)
        self.assertFalse(any(x.rule == "TOOL_CHAIN" for x in f))

    def test_tool_chain_endpoint_merged_via_inventory(self):
        # network actor 10.0.0.5: RECON + EXPLOIT; endpoint host LAB-WEB maps to 10.0.0.5 so its
        # EXEC stage merges with the network stages and completes the chain
        evs = []
        evs += [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        for i in range(12):
            evs.append(http(1004 + i * 0.05, "10.0.0.5", "10.0.0.9", url=f"/admin/{i}.php", ua="Mozilla/5.0", status=404))
        evs.append(http(1006, "10.0.0.5", "10.0.0.9", url="/vuln/exec?cmd=id", ua="Mozilla/5.0", status=200))
        # endpoint: web server spawns bash that calls out to port 4444
        evs.append(proc(1010, "/bin/bash", "bash -c curl http://10.0.0.9:4444/beacon", parent="/usr/sbin/apache2", hostname="LAB-WEB"))
        evs.append(Event(ts=1010.2, source="sysmon", kind="netconnect", hostname="LAB-WEB", image="/usr/bin/curl", dest_ip="10.0.0.9", dest_port=4444))
        f = detect_behaviour(evs, host_ip_map={"LAB-WEB": "10.0.0.5"})
        chains = [x for x in f if x.rule == "TOOL_CHAIN"]
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].actor, "10.0.0.5")
        # the sliding-window state machine fires as soon as the chain is complete (RECON+EXPLOIT+EXEC)
        self.assertIn("RECON", chains[0].summary)
        self.assertIn("EXPLOIT", chains[0].summary)
        self.assertIn("EXEC", chains[0].summary)
        self.assertEqual(chains[0].ts, 1010)
        # without the inventory map the endpoint host is a separate actor and cannot form the chain
        f2 = detect_behaviour(evs, host_ip_map={})
        self.assertFalse(any(x.rule == "TOOL_CHAIN" for x in f2))

    def test_tool_chain_endpoint_c2_merged_via_inventory(self):
        # network RECON + EXPLOIT and an endpoint-only C2 netconnect attributed through the map
        evs = []
        evs += [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        for i in range(12):
            evs.append(http(1004 + i * 0.05, "10.0.0.5", "10.0.0.9", url=f"/admin/{i}.php", ua="Mozilla/5.0", status=404))
        evs.append(http(1006, "10.0.0.5", "10.0.0.9", url="/vuln/exec?cmd=id", ua="Mozilla/5.0", status=200))
        evs.append(Event(ts=1020, source="sysmon", kind="netconnect", hostname="LAB-WEB", image="/usr/bin/curl", dest_ip="10.0.0.9", dest_port=4444))
        f = detect_behaviour(evs, host_ip_map={"LAB-WEB": "10.0.0.5"})
        chains = [x for x in f if x.rule == "TOOL_CHAIN"]
        self.assertEqual(len(chains), 1)
        self.assertIn("C2", chains[0].summary)
        self.assertEqual(chains[0].ts, 1020)

    def test_tool_chain_sliding_window_ignores_old_recon(self):
        # CR-03: an early RECON stage from long ago must not suppress a later, tight chain
        evs = []
        evs += [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]  # RECON at ~1002
        evs.append(Event(ts=2900, source="auth", kind="logon", src_ip="10.0.0.5", user="admin", success=True))  # EXEC
        for i in range(12):
            evs.append(http(3000 + i * 0.05, "10.0.0.5", "10.0.0.9", url=f"/admin/{i}.php", ua="Mozilla/5.0", status=404))
        evs.append(http(3002, "10.0.0.5", "10.0.0.9", url="/vuln/exec?cmd=id", ua="Mozilla/5.0", status=200))  # EXPLOIT
        evs.append(Event(ts=3003, source="sysmon", kind="netconnect", hostname="LAB-WEB", image="/usr/bin/curl", dest_ip="10.0.0.9", dest_port=4444))  # C2
        chains = [x for x in detect_behaviour(evs, host_ip_map={"LAB-WEB": "10.0.0.5"}) if x.rule == "TOOL_CHAIN"]
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].ts, 3003)
        self.assertNotIn("RECON", chains[0].summary)  # the RECON at ~1002 is outside chain_window (300 s)
        self.assertIn("EXEC", chains[0].summary)
        self.assertIn("EXPLOIT", chains[0].summary)
        self.assertIn("C2", chains[0].summary)

    def test_tool_chain_outside_window_negative(self):
        evs = []
        evs += [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        evs.append(Event(ts=1400, source="auth", kind="logon", src_ip="10.0.0.5", user="admin", success=True))
        for i in range(12):
            evs.append(http(2000 + i * 0.05, "10.0.0.5", "10.0.0.9", url=f"/admin/{i}.php", ua="Mozilla/5.0", status=404))
        evs.append(http(2002, "10.0.0.5", "10.0.0.9", url="/vuln/exec?cmd=id", ua="Mozilla/5.0", status=200))
        self.assertFalse(any(x.rule == "TOOL_CHAIN" for x in detect_behaviour(evs)))

    def test_http_error_ratio_is_configurable(self):
        # CR-01: the EXPLOIT stage threshold comes from config, not a hard-coded constant
        evs = []
        evs += [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        # 2 errors then 1 success: error ratio 2/3 = 0.667; with threshold 0.9 the EXPLOIT stage never forms
        evs.append(http(1004.0, "10.0.0.5", "10.0.0.9", url="/admin/a.php", ua="Mozilla/5.0", status=404))
        evs.append(http(1004.1, "10.0.0.5", "10.0.0.9", url="/admin/b.php", ua="Mozilla/5.0", status=404))
        for i in range(8):
            evs.append(http(1004.2 + i * 0.05, "10.0.0.5", "10.0.0.9", url=f"/admin/c{i}.php", ua="Mozilla/5.0", status=404))
        evs.append(http(1006, "10.0.0.5", "10.0.0.9", url="/vuln/exec?cmd=id", ua="Mozilla/5.0", status=200))
        evs.append(Event(ts=1008, source="auth", kind="logon", src_ip="10.0.0.5", user="admin", success=True))
        self.assertTrue(any(x.rule == "TOOL_CHAIN" for x in detect_behaviour(evs)))
        self.assertFalse(any(x.rule == "TOOL_CHAIN" for x in detect_behaviour(evs, {"http_error_ratio": 0.95})))

    def test_credential_burst_resets_after_silence_window(self):
        # CR-04: a second spraying campaign after a quiet cred_window_s is reported again
        evs = [Event(ts=1000 + i, source="auth", kind="logon", src_ip="10.0.0.5", user=f"user{i % 4}", success=False) for i in range(12)]
        evs += [Event(ts=2000 + i, source="auth", kind="logon", src_ip="10.0.0.5", user=f"user{i % 4}", success=False) for i in range(12)]
        creds = [f for f in detect_behaviour(evs) if f.rule == "CREDENTIAL_BURST"]
        self.assertEqual([c.ts for c in creds], [1009, 2009])  # 10th failure of each campaign

    def test_credential_burst_continuous_campaign_is_one_finding(self):
        # failures every 5 s keep the burst alive; it must not re-fire every cred_window_s
        evs = [Event(ts=1000 + i * 5, source="auth", kind="logon", src_ip="10.0.0.5", user="bob", success=False) for i in range(60)]
        creds = [f for f in detect_behaviour(evs) if f.rule == "CREDENTIAL_BURST"]
        self.assertEqual(len(creds), 1)

    def test_no_alerts_on_empty(self):
        self.assertEqual(detect_signature([]), [])
        self.assertEqual(detect_behaviour([]), [])


class CorrelationReportTests(unittest.TestCase):
    def test_correlate_clusters_shared_actor(self):
        evs = [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
        evs.append(http(1005, "10.0.0.5", "10.0.0.9", ua="artex-agent/0.9"))
        evs.append(flow(1010, "10.0.0.9", "10.0.0.5", 4444, btx=20, brx=4))
        findings = detect_signature(evs) + detect_behaviour(evs)
        incs = correlate(findings, evs)
        self.assertGreaterEqual(len(incs), 1)
        self.assertTrue(any("SCAN_BURST" in i["rules"] for i in incs))
        self.assertTrue(all(0 < i["score"] <= 100 for i in incs))

    def test_write_outputs(self):
        with tempfile.TemporaryDirectory() as td:
            evs = [flow(1000 + i * 0.05, "10.0.0.5", "10.0.0.9", 1 + i, syn_only=True) for i in range(40)]
            findings = detect_behaviour(evs)
            incs = correlate(findings, evs)
            res = write_outputs(td, findings, incs, evs, {"events": len(evs)})
            for name in ("alerts.json", "incidents.json", "summary.json", "timeline.csv", "iocs.csv", "report.html", "manifest.json"):
                self.assertTrue((Path(td) / name).is_file(), name)
            html = (Path(td) / "report.html").read_text(encoding="utf-8")
            self.assertIn("Limitations", html)
            self.assertIn("SCAN_BURST", html)
            self.assertEqual(res["summary"]["findings"], len(findings))


if __name__ == "__main__":
    unittest.main()
