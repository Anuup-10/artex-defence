"""C2 listener stub for the lab: accepts TCP connections on --port and logs payloads.

Run only inside the isolated lab. Usage: python3 mock_agent/c2_listener.py --port 4444 --log c2.log
"""
from __future__ import annotations

import argparse
import socket
import threading
import time
from pathlib import Path


def serve(port: int, log_path: Path, bind_host: str = "127.0.0.1") -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, port))
    srv.listen(8)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(f"{time.time():.3f} listener started on {bind_host}:{port}\n")
        fh.flush()
        while True:
            conn, addr = srv.accept()
            try:
                conn.settimeout(0.5)
                data = b""
                try:
                    data = conn.recv(4096)
                except Exception:
                    pass
                fh.write(f"{time.time():.3f} conn from {addr[0]}:{addr[1]} data={data[:200]!r}\n")
                fh.flush()
                conn.sendall(b"OK\n")
            finally:
                conn.close()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=4444)
    ap.add_argument("--host", default="127.0.0.1", help="bind address (default loopback only)")
    ap.add_argument("--log", default="c2.log")
    a = ap.parse_args()
    serve(a.port, Path(a.log), a.host)


if __name__ == "__main__":
    main()
