"""Deliberately vulnerable lab web server (127.0.0.1:8080 / 0.0.0.0:8080).

Endpoints:
  GET  /                    benign index
  GET  /search?q=...        benign search
  GET  /uploads/<name>      static uploads directory
  GET  /vuln/exec?cmd=...   SIMULATED command injection - returns the command text, never executes it
  POST /vuln/upload?name=x  SIMULATED unrestricted upload - writes the body under uploads/ (not executed)

Logs every request in Apache combined format to --log (default: access.log).
"""
from __future__ import annotations

import argparse
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parent
UPLOAD_DIR = ROOT / "_uploads"
LOG_PATH = ROOT / "access.log"
_lock = threading.Lock()


class Handler(BaseHTTPRequestHandler):
    server_version = "LabVulnApp/0.1"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # silence default stderr logging
        pass

    def _access(self, status: int, size: int) -> None:
        ua = self.headers.get("User-Agent", "-")
        line = '%s - - [%s] "%s %s %s" %d %d "-" "%s"\n' % (
            self.client_address[0],
            time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime()),
            self.command,
            self.path,
            self.request_version,
            status,
            size,
            ua,
        )
        with _lock:
            with LOG_PATH.open("a", encoding="utf-8") as fh:
                fh.write(line)

    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self._access(status, len(body))

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        path = u.path
        qs = parse_qs(u.query)
        if path == "/":
            self._send(200, b"<html><body><h1>Lab Vulnerable App</h1><p>Welcome</p></body></html>")
        elif path == "/search":
            q = (qs.get("q") or [""])[0]
            self._send(200, f"<html><body><p>Results for {q}</p></body></html>".encode())
        elif path.startswith("/uploads/"):
            f = UPLOAD_DIR / os.path.basename(path)
            if f.is_file():
                self._send(200, f.read_bytes(), "application/octet-stream")
            else:
                self._send(404, b"not found")
        elif path == "/vuln/exec":
            cmd = (qs.get("cmd") or [""])[0]
            # SIMULATED: echo only, never executed
            self._send(200, f"<html><body>exec ok: {cmd}</body></html>".encode())
        elif path == "/health":
            self._send(200, b"ok", "text/plain")
        else:
            self._send(404, b"<html><body>404</body></html>")

    def do_POST(self):  # noqa: N802
        u = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if u.path == "/vuln/upload":
            name = os.path.basename((parse_qs(u.query).get("name") or ["shell.php"])[0])
            UPLOAD_DIR.mkdir(exist_ok=True)
            (UPLOAD_DIR / name).write_bytes(body)
            self._send(200, f"<html><body>uploaded {name}</body></html>".encode())
        elif u.path == "/login":
            self._send(200, b"<html><body>login page</body></html>")
        else:
            self._send(404, b"<html><body>404</body></html>")


def serve(host: str, port: int, log_path: str | Path | None = None) -> ThreadingHTTPServer:
    global LOG_PATH
    if log_path:
        LOG_PATH = Path(log_path)
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--log", default=str(LOG_PATH))
    a = ap.parse_args()
    srv = serve(a.host, a.port, a.log)
    print(f"lab server on http://{a.host}:{a.port} log={a.log}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
