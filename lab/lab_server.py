#!/usr/bin/env python3
"""Local loopback-only SQLi test lab for SQLi_Scanner (stdlib + sqlite3)."""

from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from lab.db import LabDatabase
from lab.handlers import dispatch_get, dispatch_post


class LabServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int]) -> None:
        self.db = LabDatabase()
        super().__init__(address, LabHandler)

    def server_close(self) -> None:
        self.db.close()
        super().server_close()


class LabHandler(BaseHTTPRequestHandler):
    def log_message(self, _fmt: str, *_args: object) -> None:
        return

    def _reply(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._reply(*dispatch_get(self.server.db, self.path, self.headers))

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        ctype = self.headers.get("Content-Type", "")
        try:
            res = dispatch_post(self.server.db, urlsplit(self.path).path, ctype, body)
        except Exception as exc:
            res = (400, "application/json", f'{{"error":"{exc}"}}'.encode())
        self._reply(*res)


def create_lab_server(host: str = "127.0.0.1", port: int = 8080) -> LabServer:
    return LabServer((host, port))


def main() -> int:
    parser = argparse.ArgumentParser(description="Local loopback SQLi lab server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    server = create_lab_server(args.host, args.port)
    host, port = server.server_address
    print(f"SQLi local lab running at http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped local lab.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
