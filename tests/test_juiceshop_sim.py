"""Offline SQLite simulation of OWASP Juice Shop product search (no network)."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import config
from checks import cases
from web.service import ScanRunner


def _make_db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:", check_same_thread=False)
    con.execute(
        """
        CREATE TABLE Products (
            id INTEGER PRIMARY KEY,
            name TEXT,
            description TEXT,
            price REAL,
            imageUrl TEXT,
            deletedAt TEXT,
            createdAt TEXT,
            updatedAt TEXT
        )
        """
    )
    con.executemany(
        "INSERT INTO Products VALUES (?, ?, ?, ?, ?, NULL, ?, ?)",
        [
            (1, "Apple Juice", "Tasty fruit", 1.99, "/a.jpg", "t0", "t0"),
            (2, "Orange Juice", "Citrus fruit", 2.49, "/o.jpg", "t0", "t0"),
        ],
    )
    con.commit()
    return con


class _JuiceShopHandler(BaseHTTPRequestHandler):
    con: sqlite3.Connection
    lock = threading.Lock()

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/rest/products/search":
            self.send_response(404)
            self.end_headers()
            return
        q = parse_qs(parsed.query, keep_blank_values=True).get("q", [""])[0]
        # Same query shape as the vulnerable Juice Shop product search.
        sql = (
            "SELECT * FROM Products WHERE ((name LIKE '%{q}%' "
            "OR description LIKE '%{q}%') AND deletedAt IS NULL) ORDER BY name"
        ).format(q=q)
        try:
            with self.lock:
                rows = self.con.execute(sql).fetchall()
            cols = [d[0] for d in self.con.execute(sql).description]
            payload = json.dumps(
                {"data": [dict(zip(cols, row)) for row in rows]}
            ).encode("utf-8")
            status = 200
        except sqlite3.Error:
            payload = b'{"error":"Internal Server Error"}'
            status = 500
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class TestJuiceShopSimulation(unittest.TestCase):
    def setUp(self) -> None:
        self._old_loopback = config.ALLOW_LOOPBACK
        self._old_ports = config.ALLOWED_PORTS
        con = _make_db()
        self.con = con

        handler = type(
            "BoundJuiceShopHandler",
            (_JuiceShopHandler,),
            {"con": con},
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        config.ALLOW_LOOPBACK = True
        config.ALLOWED_PORTS = (self.port,)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.con.close()
        config.ALLOW_LOOPBACK = self._old_loopback
        config.ALLOWED_PORTS = self._old_ports

    def _wait(self, runner: ScanRunner) -> dict:
        for _ in range(500):
            st = runner.get_status()
            if st["state"] != "running":
                return st
            time.sleep(0.01)
        self.fail("scan did not finish in time")

    def test_paren2_case_payloads(self) -> None:
        self.assertTrue(
            any(c.context == "paren2" for c in cases.error_cases("auto", "auto"))
        )
        self.assertTrue(
            any(c.context == "paren2" for c in cases.boolean_cases("auto", "auto"))
        )
        union = cases.union_cases(8, "sqlite", "paren2")
        self.assertEqual(len(union), 8)
        self.assertTrue(all(c.payload_template.startswith("1')) UNION SELECT") for c in union))

    def test_end_to_end_scan_against_juice_shop_shaped_sqlite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            out.mkdir()
            runner = ScanRunner(output_dir=out, project_root=tmp)
            runner.start(
                {
                    "url": f"http://127.0.0.1:{self.port}/rest/products/search?q=apple",
                    "params": ["q"],
                    "method": "GET",
                    "dbms": "sqlite",
                    "context": "auto",
                    "mode": "full",
                    "delay": 0.0,
                    "timeout": 3.0,
                    "max_requests": 120,
                }
            )
            st = self._wait(runner)
            self.assertEqual(st["state"], "completed", st)
            saved = json.loads(
                (out / st["report_filename"]).read_text(encoding="utf-8")
            )
            summary = saved["summaries"][0]
            union = summary["evidence_summary"]["union"]
            self.assertIn(8, union["column_counts"])
            self.assertTrue(union["hits"])
            self.assertEqual(summary["status"], "likely")
            base = saved["baseline"]
            self.assertEqual(base["median_response_length"] > 0, True)


if __name__ == "__main__":
    unittest.main()
