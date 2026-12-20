"""Extra unit tests for engine.ingest (stdlib unittest)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.ingest import (
    events_from_access_log,
    events_from_auth_log,
    events_from_jsonl,
    events_from_suricata,
    events_from_sysmon,
    load_events,
    parse_ts,
)


def eve_line(**rec) -> str:
    return json.dumps(rec)


class SuricataTimestampTests(unittest.TestCase):
    def test_iso_timestamp_key_is_parsed(self):
        line = eve_line(
            timestamp="2026-12-20T10:00:01.123456+0000",
            event_type="flow",
            src_ip="10.0.0.5",
            dest_ip="10.0.0.9",
            dest_port=80,
            proto="TCP",
            flow={"bytes_toserver": 10, "bytes_toclient": 0},
        )
        evs = events_from_suricata([line])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, parse_ts("2026-12-20T10:00:01.123456+0000"))
        self.assertAlmostEqual(evs[0].ts, 1797760801.123456, places=6)

    def test_numeric_ts_fallback_when_timestamp_absent(self):
        line = eve_line(event_type="flow", ts=1797760800, src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=80)
        evs = events_from_suricata([line])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, 1797760800.0)

    def test_timestamp_key_wins_over_ts(self):
        line = eve_line(timestamp="2026-12-20T10:00:05.000000+0000", ts=1.0, event_type="http", src_ip="10.0.0.5", dest_ip="10.0.0.9", http={"url": "/"})
        evs = events_from_suricata([line])
        self.assertEqual(evs[0].ts, 1797760805.0)

    def test_missing_both_timestamps_defaults_to_zero(self):
        evs = events_from_suricata([eve_line(event_type="flow", src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=80)])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, 0.0)

    def test_blank_and_invalid_lines_skipped(self):
        lines = ["", "   ", "{not json", "[]", "[1, 2]", '"just a string"', "42", "null", eve_line(event_type="unknown_kind", src_ip="10.0.0.5")]
        self.assertEqual(events_from_suricata(lines), [])

    def test_non_object_json_lines_do_not_hide_valid_records(self):
        lines = ["[]", eve_line(timestamp="2026-12-20T10:00:00+0000", event_type="flow", src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=80)]
        evs = events_from_suricata(lines)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].kind, "flow")

    def test_dns_tls_alert_fileinfo_variants(self):
        lines = [
            eve_line(timestamp="2026-12-20T10:00:00+0000", event_type="dns", src_ip="10.0.0.5", dest_ip="8.8.8.8", dns={"rrname": "evil.example", "rrtype": "A", "rcode": "NOERROR"}),
            eve_line(timestamp="2026-12-20T10:00:01+0000", event_type="tls", src_ip="10.0.0.5", dest_ip="10.0.0.9", tls={"sni": "evil.example", "ja3": {"hash": "abc123"}, "ja4": "t13d"}),
            eve_line(timestamp="2026-12-20T10:00:02+0000", event_type="alert", src_ip="10.0.0.5", dest_ip="10.0.0.9", alert={"signature": "ET TEST", "signature_id": 7, "category": "misc", "severity": 2}),
            eve_line(timestamp="2026-12-20T10:00:03+0000", event_type="fileinfo", src_ip="10.0.0.5", dest_ip="10.0.0.9", fileinfo={"filename": "shell.php", "sha256": "deadbeef", "size": 42, "magic": "PHP"}),
        ]
        evs = events_from_suricata(lines)
        self.assertEqual([e.kind for e in evs], ["dns", "tls", "alert", "fileinfo"])
        self.assertEqual(evs[0].host, "evil.example")
        self.assertEqual(evs[0].details, "A")
        self.assertEqual(evs[0].extra["rcode"], "NOERROR")
        self.assertEqual(evs[1].host, "evil.example")
        self.assertEqual(evs[1].extra, {"ja3": "abc123", "ja4": "t13d"})
        self.assertEqual(evs[2].details, "ET TEST")
        self.assertEqual(evs[2].extra["signature_id"], 7)
        self.assertEqual(evs[3].details, "shell.php")
        self.assertEqual(evs[3].extra["sha256"], "deadbeef")


class JsonlTests(unittest.TestCase):
    def test_requires_ts_and_kind(self):
        lines = [
            json.dumps({"ts": 1000, "source": "sysmon", "kind": "process", "hostname": "kali-lab", "image": "/bin/sh", "cmdline": "sh -c id"}),
            json.dumps({"ts": 1001, "source": "web", "kind": "flow"}),  # ok
            json.dumps({"ts": 1002, "source": "web"}),  # missing kind
            json.dumps({"source": "web", "kind": "flow"}),  # missing ts
            json.dumps({"source": "x", "kind": "flow"}),
            json.dumps({"ts": 1003, "kind": "flow"}),  # missing source -> skipped, not TypeError
            json.dumps({"ts": 1004, "source": "", "kind": "flow"}),  # empty source -> skipped
            json.dumps({"ts": 1005, "source": None, "kind": "flow"}),  # null source -> skipped
            "not json",
            "",
            "[1, 2, 3]",
        ]
        evs = events_from_jsonl(lines)
        self.assertEqual(len(evs), 2)
        self.assertEqual(evs[0].kind, "process")
        self.assertEqual(evs[0].hostname, "kali-lab")
        self.assertEqual(evs[0].ts, 1000.0)
        self.assertEqual(evs[1].kind, "flow")

    def test_ts_is_parsed_from_string_and_unknown_fields_ignored(self):
        lines = [
            json.dumps({"ts": "2026-12-20T10:00:00+0000", "source": "sysmon", "kind": "netconnect", "dest_ip": "10.0.0.9", "dest_port": 4444, "extra": {"ignored": True}, "bogus": "x"}),
        ]
        evs = events_from_jsonl(lines)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, 1797760800.0)
        self.assertEqual(evs[0].dest_port, 4444)
        self.assertEqual(evs[0].extra, {})  # 'extra' excluded from constructor kwargs

    def test_bad_ts_becomes_zero_not_error(self):
        evs = events_from_jsonl([json.dumps({"ts": "not-a-time", "source": "web", "kind": "flow"})])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, 0.0)


class AccessLogExtraTests(unittest.TestCase):
    def test_quoted_double_quote_in_url_is_preserved(self):
        # A literal `"` in the request target: the regex greedily extends the URL to the last
        # quote of the request line and still parses status, referer and UA correctly.
        line = '10.0.0.5 - - [20/Dec/2026:10:00:01 +0000] "GET /search?q=a"b HTTP/1.1" 200 55 "-" "artex-agent/0.9"'
        evs = events_from_access_log([line])
        self.assertEqual(len(evs), 1)
        e = evs[0]
        self.assertEqual(e.url, '/search?q=a"b')
        self.assertEqual(e.method, "GET")
        self.assertEqual(e.status, 200)
        self.assertEqual(e.bytes_rx, 55)
        self.assertEqual(e.ua, "artex-agent/0.9")
        self.assertEqual(e.ts, 1797760801.0)
        self.assertEqual(e.source, "web")
        self.assertEqual(e.kind, "access")
        self.assertEqual(e.src_ip, "10.0.0.5")

    def test_missing_referer_ua_and_dash_size(self):
        line = '10.0.0.5 - - [20/Dec/2026:10:00:01 +0000] "GET /plain HTTP/1.1" 404 -'
        evs = events_from_access_log([line])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ua, "")
        self.assertEqual(evs[0].bytes_rx, 0)
        self.assertEqual(evs[0].status, 404)

    def test_unparseable_time_and_non_matching_lines(self):
        bad_time = '10.0.0.5 - - [not-a-time] "GET / HTTP/1.1" 200 1 "-" "-"'
        evs = events_from_access_log([bad_time])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, 0.0)
        self.assertEqual(events_from_access_log(["not an access log line", "", '10.0.0.5 - - [20/Dec/2026:10:00:01 +0000] "broken']), [])

    def test_access_log_ts_non_utc_offset(self):
        line = '10.0.0.5 - - [20/Dec/2026:12:00:01 +0200] "GET / HTTP/1.1" 200 1 "-" "-"'
        evs = events_from_access_log([line])
        self.assertEqual(evs[0].ts, 1797760801.0)


class AuthLogExtraTests(unittest.TestCase):
    def test_failed_and_accepted_lines(self):
        lines = [
            "Dec 20 10:00:00 kali sshd[123]: Failed password for invalid user admin from 10.0.0.5 port 4000 ssh2",
            "Dec 20 10:00:01 kali sshd[123]: Failed publickey for alice from 10.0.0.6 port 4001 ssh2",
            "Dec 20 10:00:02 kali sshd[123]: Failed none for bob from 10.0.0.7 port 4002 ssh2",
            "Dec 20 10:00:03 kali sshd[124]: Accepted password for bob from 10.0.0.8 port 2222 ssh2",
            "Dec 20 10:00:04 kali sshd[124]: Accepted publickey for root from 10.0.0.9 port 2223 ssh2: RSA SHA256:abc",
            "Dec 20 10:00:05 kali sshd[125]: Connection closed by 10.0.0.8 port 1234",
            "Dec 20 10:00:06 kali sshd[125]: Disconnected from user bob 10.0.0.8 port 1234",
        ]
        evs = events_from_auth_log(lines)
        self.assertEqual(len(evs), 5)
        self.assertEqual([e.success for e in evs], [False, False, False, True, True])
        self.assertEqual([e.user for e in evs], ["admin", "alice", "bob", "bob", "root"])
        self.assertEqual([e.src_ip for e in evs], ["10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.8", "10.0.0.9"])
        self.assertEqual([e.src_port for e in evs], [4000, 4001, 4002, 2222, 2223])
        self.assertEqual(evs[0].ts, 1797760800.0)
        self.assertEqual(evs[4].ts, 1797760804.0)
        self.assertTrue(all(e.source == "auth" and e.kind == "logon" for e in evs))
        self.assertEqual(evs[0].details, "Failed password")
        self.assertEqual(evs[1].details, "Failed publickey")
        self.assertEqual(evs[2].details, "Failed none")
        self.assertEqual(evs[3].details, "Accepted password")
        self.assertEqual(evs[4].details, "Accepted publickey")

    def test_year_and_tz_offset(self):
        lines = ["Dec 20 10:00:00 kali sshd[123]: Failed password for root from 10.0.0.5 port 22 ssh2"]
        self.assertEqual(events_from_auth_log(lines, year=2025)[0].ts, parse_ts("2025-12-20T10:00:00+0000"))
        # tz_offset_hours=2 means the log clock is UTC+2, so UTC is two hours earlier
        self.assertEqual(events_from_auth_log(lines, tz_offset_hours=2)[0].ts, parse_ts("2026-12-20T08:00:00+0000"))

    def test_line_without_syslog_prefix_gets_zero_ts(self):
        evs = events_from_auth_log(["sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2"])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, 0.0)
        self.assertEqual(evs[0].user, "root")

    def test_invalid_month_gives_zero_ts(self):
        evs = events_from_auth_log(["Foo 20 10:00:00 kali sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2"])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].ts, 0.0)


class LoadEventsDirectoryTests(unittest.TestCase):
    def _write(self, root: Path, name: str, text: str) -> None:
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")

    def test_directory_dispatch_and_ignored_files(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # recognised
            self._write(
                root,
                "eve.json",
                "\n".join(
                    [
                        eve_line(timestamp="2026-12-20T10:00:00+0000", event_type="flow", src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=80, flow={"bytes_toserver": 1}),
                        eve_line(timestamp="2026-12-20T10:00:01+0000", event_type="http", src_ip="10.0.0.5", dest_ip="10.0.0.9", http={"url": "/a", "http_user_agent": "curl/8"}),
                    ]
                ),
            )
            self._write(
                root,
                "sysmon.xml",
                """<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                <Event><System><EventID>1</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:02.0000000Z"/></System>
                <EventData><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data><Data Name="CommandLine">cmd.exe /c whoami</Data></EventData></Event>
                </Events>""",
            )
            self._write(root, "access.log", '10.0.0.5 - - [20/Dec/2026:10:00:03 +0000] "GET /x HTTP/1.1" 200 5 "-" "Mozilla/5.0"\n')
            self._write(root, "endpoint.jsonl", json.dumps({"ts": 1797760804, "source": "sysmon", "kind": "process", "hostname": "kali-lab", "cmdline": "id"}) + "\n")
            # ignored (even though they contain content that would parse if dispatched)
            self._write(root, "c2.log", "1797760805.000 conn from 127.0.0.1:5555 data=b'id'\n")
            self._write(root, "capture.pcap", "\xd4\xc3\xb2\xa1binary")
            self._write(root, "suricata.log", eve_line(timestamp="2026-12-20T10:00:06+0000", event_type="flow", src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=81))
            self._write(root, "notes.txt", "hello")

            evs = load_events(root)
            self.assertEqual(len(evs), 5)
            self.assertEqual([e.kind for e in evs], ["flow", "http", "process", "access", "process"])
            self.assertEqual([e.source for e in evs], ["suricata", "suricata", "sysmon", "web", "sysmon"])
            self.assertEqual([e.ts for e in evs], sorted(e.ts for e in evs))
            self.assertEqual(evs[-1].hostname, "kali-lab")
            self.assertEqual(evs[2].hostname, "WIN-LAB")

    def test_auth_log_and_access_log_rotated_names(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, "auth.log", "Dec 20 10:00:00 kali sshd[1]: Accepted password for bob from 10.0.0.8 port 2222 ssh2\n")
            self._write(root, "auth.log.1", "Dec 20 09:00:00 kali sshd[1]: Failed password for root from 10.0.0.5 port 22 ssh2\n")
            self._write(root, "access.log.1", '10.0.0.5 - - [20/Dec/2026:10:00:03 +0000] "GET /x HTTP/1.1" 200 5 "-" "Mozilla/5.0"\n')
            evs = load_events(root)
            self.assertEqual(len(evs), 3)
            self.assertEqual(sorted(e.source for e in evs), ["auth", "auth", "web"])

    def test_recursive_scan_and_sorting(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._write(root, Path("raw") / "eve.json", eve_line(timestamp="2026-12-20T10:00:02+0000", event_type="flow", src_ip="10.0.0.5", dest_ip="10.0.0.9", dest_port=80))
            self._write(root, Path("raw") / "endpoint.jsonl", json.dumps({"ts": 1797760801, "source": "sysmon", "kind": "process", "hostname": "kali-lab"}) + "\n")
            evs = load_events(root)
            self.assertEqual([e.ts for e in evs], [1797760801.0, 1797760802.0])

    def test_single_file_path(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sysmon_part1.xml"
            p.write_text(
                """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                <System><EventID>11</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:00.0000000Z"/></System>
                <EventData><Data Name="TargetFilename">C:\\inetpub\\wwwroot\\shell.aspx</Data></EventData></Event>""",
                encoding="utf-8",
            )
            evs = load_events(p)
            self.assertEqual(len(evs), 1)
            self.assertEqual(evs[0].kind, "filecreate")
            self.assertIn("shell.aspx", evs[0].target)

    def test_missing_path_returns_empty(self):
        self.assertEqual(load_events(Path(tempfile.gettempdir()) / "does-not-exist-artex-dir"), [])


class SysmonExtraTests(unittest.TestCase):
    def test_netconnect_and_dns_and_other_event_ids(self):
        xml = """<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <Event><System><EventID>3</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:00.0000000Z"/></System>
        <EventData><Data Name="Image">C:\\Windows\\System32\\curl.exe</Data><Data Name="DestinationIp">10.0.0.9</Data><Data Name="DestinationPort">4444</Data><Data Name="Protocol">tcp</Data></EventData></Event>
        <Event><System><EventID>22</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:01.0000000Z"/></System>
        <EventData><Data Name="QueryName">evil.example</Data><Data Name="QueryResults">10.0.0.9;</Data></EventData></Event>
        <Event><System><EventID>19</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:02.0000000Z"/></System>
        <EventData><Data Name="EventType">WmiEventFilter</Data></EventData></Event>
        </Events>"""
        evs = events_from_sysmon(xml)
        self.assertEqual([e.kind for e in evs], ["netconnect", "dns", "other"])
        self.assertEqual(evs[0].dest_ip, "10.0.0.9")
        self.assertEqual(evs[0].dest_port, 4444)
        self.assertEqual(evs[1].host, "evil.example")
        self.assertEqual(evs[2].details, "WmiEventFilter")
        self.assertEqual(evs[2].extra["event_id"], 19)

    def test_single_event_without_wrapper_and_bad_xml(self):
        single = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><EventID>1</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:00.0000000Z"/></System>
        <EventData><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data><Data Name="CommandLine">cmd.exe /c dir</Data></EventData></Event>"""
        evs = events_from_sysmon(single)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0].kind, "process")
        self.assertEqual(evs[0].ts, 1797760800.0)
        self.assertEqual(events_from_sysmon(""), [])
        self.assertEqual(events_from_sysmon("   "), [])
        self.assertEqual(events_from_sysmon("<not-xml"), [])

    def test_multiple_event_roots_without_wrapper(self):
        ev_xml = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System><EventID>1</EventID><Computer>WIN-LAB</Computer><TimeCreated SystemTime="2026-12-20T10:00:00.0000000Z"/></System>
        <EventData><Data Name="Image">C:\\Windows\\System32\\cmd.exe</Data></EventData></Event>"""
        evs = events_from_sysmon(ev_xml + ev_xml)
        self.assertEqual(len(evs), 2)


if __name__ == "__main__":
    unittest.main()
