"""Run all lab scenarios end-to-end and evaluate the engine.

For each scenario:
  1. start the lab web server and a C2 listener on 127.0.0.1
  2. start tcpdump capturing loopback traffic to raw/capture.pcap
  3. run the mock agent scenario
  4. stop capture, replay the pcap through Suricata offline (-r, EVE JSON) and run the engine
  5. write report/ and ground_truth.json and evaluate for that scenario

Only loopback (127.0.0.1) traffic is generated and captured.
Usage: python3 -m scripts.run_scenarios [--scenarios S1_benign,...] [--evidence evidence]
"""
from __future__ import annotations

import argparse
import json
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.cli import analyse  # noqa: E402
from engine.evaluate import evaluate_scenario  # noqa: E402
from engine.ingest import load_events  # noqa: E402
from engine.report import write_outputs  # noqa: E402
from mock_agent import agent  # noqa: E402

PORT = 8080
C2_PORT = 4444
SURICATA_CONF = Path("/etc/suricata/suricata.yaml")  # Debian/Kali default config, eve.json enabled
SURICATA_RULES = ROOT / "config" / "suricata" / "lab.rules"


def _wait_port(port: int, timeout: float = 5.0) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        s = socket.socket()
        s.settimeout(0.2)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        finally:
            s.close()
        time.sleep(0.1)
    return False


class LabServer:
    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.srv = None
        self.thread = None

    def start(self):
        from mock_agent.lab_server import serve

        self.srv = serve("127.0.0.1", PORT, self.log_path)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        _wait_port(PORT)

    def stop(self):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()


class C2Listener:
    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.sock = None
        self.stop_evt = threading.Event()
        self.thread = None

    def start(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", C2_PORT))
        self.sock.listen(8)
        self.sock.settimeout(0.3)
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        _wait_port(C2_PORT)

    def _loop(self):
        with self.log_path.open("a", encoding="utf-8") as fh:
            while not self.stop_evt.is_set():
                try:
                    conn, addr = self.sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    conn.settimeout(0.3)
                    try:
                        data = conn.recv(4096)
                    except Exception:
                        data = b""
                    fh.write(f"{time.time():.3f} conn from {addr[0]}:{addr[1]} data={data[:200]!r}\n")
                    fh.flush()
                    conn.sendall(b"OK\n")
                finally:
                    conn.close()

    def stop(self):
        self.stop_evt.set()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass


def run_one(scenario: str, evidence_root: Path) -> dict:
    sc_dir = evidence_root / scenario
    if sc_dir.exists():
        shutil.rmtree(sc_dir)
    raw = sc_dir / "raw"
    raw.mkdir(parents=True)
    access_log = raw / "access.log"
    c2_log = raw / "c2.log"
    endpoint_log = raw / "endpoint.jsonl"
    pcap = raw / "capture.pcap"
    eve = raw / "eve.json"
    suri_log = raw / "suricata.log"

    server = LabServer(access_log)
    c2 = C2Listener(c2_log)
    server.start()
    c2.start()
    time.sleep(0.3)

    # tcpdump needs CAP_NET_RAW; the lab user has passwordless sudo (sudo -n)
    tcpdump = subprocess.Popen(["sudo", "-n", "tcpdump", "-i", "lo", "-w", str(pcap), "-s", "0", "-U", "tcp"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.4)

    try:
        gt = agent.run(scenario, "127.0.0.1", PORT, sc_dir, C2_PORT, endpoint_log)
    finally:
        time.sleep(0.8)
        try:
            tcpdump.terminate()
            tcpdump.wait(timeout=8)
        except Exception:
            tcpdump.kill()
        server.stop()
        c2.stop()

    # Replay the capture through Suricata offline. This is deterministic and avoids the live
    # flow-timeout delay (closed TCP flows are otherwise only logged after flow-timeouts.tcp.closed).
    with suri_log.open("wb") as errfh:
        try:
            subprocess.run(
                ["sudo", "-n", "suricata", "-c", str(SURICATA_CONF), "-S", str(SURICATA_RULES), "-r", str(pcap), "-l", str(raw), "-k", "none"],
                stdout=subprocess.DEVNULL,
                stderr=errfh,
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            errfh.write(b"\nTIMEOUT running suricata offline\n")

    # normalise capture: Suricata names eve.json in the log dir; rename if needed
    if not eve.exists():
        cands = list(raw.glob("eve*.json"))
        if cands:
            cands[0].rename(eve)

    events = load_events(raw)
    cfg = {}
    findings, incidents = analyse(events, cfg)
    write_outputs(sc_dir / "report", findings, incidents, events, {"events": len(events), "scenario": scenario})
    gt["events"] = len(events)
    (sc_dir / "ground_truth.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")
    ev = evaluate_scenario(sc_dir)
    return {"scenario": scenario, "events": len(events), "gt": gt, "eval": ev}


def merge_results(existing: list[dict], results: list[dict]) -> list[dict]:
    """Merge a new run's per-scenario results into an existing run_results.json list.

    Results are keyed by scenario name so a subset run (--scenarios S4_spoofed_ua) keeps the
    other scenarios' entries instead of overwriting the full-run file. Output is ordered by
    the canonical SCENARIOS order, then by scenario name for anything unknown.
    """
    by_scenario = {r["scenario"]: r for r in existing if isinstance(r, dict) and "scenario" in r}
    for r in results:
        by_scenario[r["scenario"]] = r
    order = {s: i for i, s in enumerate(agent.SCENARIOS)}
    return sorted(by_scenario.values(), key=lambda r: (order.get(r["scenario"], len(order)), r["scenario"]))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios", default=",".join(agent.SCENARIOS))
    ap.add_argument("--evidence", default=str(ROOT / "evidence"))
    a = ap.parse_args()
    evidence_root = Path(a.evidence)
    results = []
    for sc in [s.strip() for s in a.scenarios.split(",") if s.strip()]:
        print(f"[*] {sc} ...", flush=True)
        r = run_one(sc, evidence_root)
        results.append(r)
        ev = r["eval"]
        print(f"    events={r['events']} tp={ev['tp_rules']} fn={ev['fn_rules']} fp={ev['fp_rules']} forbidden={ev['forbidden_hit']} ttd={ev['time_to_detect_s']}", flush=True)
    results_path = evidence_root / "run_results.json"
    existing: list[dict] = []
    if results_path.is_file():
        try:
            loaded = json.loads(results_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = loaded
        except (ValueError, OSError):
            existing = []
    merged = merge_results(existing, results)
    results_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    if len(results) < len(agent.SCENARIOS):
        print(f"[i] wrote {results_path} with {len(merged)} scenario(s) (subset run merged with existing results)", flush=True)


if __name__ == "__main__":
    main()
