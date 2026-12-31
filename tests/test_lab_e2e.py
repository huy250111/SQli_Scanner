"""End-to-end CLI scans against the self-hosted local SQLite lab."""

from __future__ import annotations

import contextlib
import io
import json
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from unittest import mock

import config
import main as cli
from lab.lab_server import create_lab_server


class TestLocalLabEndToEnd(unittest.TestCase):
    def setUp(self) -> None:
        self.server = create_lab_server("127.0.0.1", 0)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.port}"
        p_loop = mock.patch.object(config, "ALLOW_LOOPBACK", True)
        p_ports = mock.patch.object(config, "ALLOWED_PORTS", (*config.ALLOWED_PORTS, self.port))
        p_loop.start()
        p_ports.start()
        self.addCleanup(p_loop.stop)
        self.addCleanup(p_ports.stop)

    def _run_cli(self, argv: list[str]) -> tuple[int, str, dict]:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with mock.patch.object(cli, "_setup_logging"), contextlib.redirect_stdout(buf):
                code = cli.main([*argv, "--delay", "0", "--dbms", "sqlite", "--output-dir", tmp])
            reports = list(Path(tmp).glob("scan_*.json"))
            data = json.loads(reports[0].read_text(encoding="utf-8")) if reports else {}
            return code, buf.getvalue(), data

    def test_query_vuln_and_safe_control(self) -> None:
        code, _, data = self._run_cli(["--url", f"{self.base}/lab/query?id=1", "--params", "id", "--context", "single_quote"])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")

        code, _, data = self._run_cli(["--url", f"{self.base}/lab/safe?id=1", "--params", "id", "--context", "single_quote"])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "not_detected")

    def test_form_csrf_header_and_juiceshop_paren2(self) -> None:
        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/form", "--method", "POST", "--content-type", "form",
            "--data", "id=1", "--csrf-field", "user_token", "--params", "form:id", "--context", "single_quote",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")

        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/header", "--header", "X-Client-Id: 1",
            "--params", "header:X-Client-Id", "--context", "single_quote",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")

        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/juiceshop?q=apple", "--params", "q", "--context", "paren2",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")

    def test_json_nested_root_array_and_multipart_import(self) -> None:
        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/json/array", "--method", "POST",
            "--json-data", '[{"id":"1","active":true}]', "--params", "jsonptr:/0/id", "--context", "single_quote",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")

        with tempfile.TemporaryDirectory() as req_dir:
            for name, param in (("nested_json.http", "jsonptr:/users/0/id"), ("multipart_upload.http", "multipart:id")):
                raw = Path("lab/requests", name).read_bytes().replace(b"127.0.0.1:8080", f"127.0.0.1:{self.port}".encode())
                req_file = Path(req_dir) / name
                req_file.write_bytes(raw)
                code, _, data = self._run_cli([
                    "--request-file", str(req_file), "--request-scheme", "http",
                    "--params", param, "--context", "single_quote",
                ])
                self.assertEqual(code, 0, name)
                self.assertEqual(data["summaries"][0]["status"], "likely", name)

    def test_index_lists_all_12_endpoints(self) -> None:
        with urllib.request.urlopen(f"{self.base}/", timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            payload = json.loads(resp.read().decode("utf-8"))
        endpoints = payload.get("endpoints") or []
        self.assertEqual(len(endpoints), 12)
        for expected in (
            "GET/POST /lab/csrf-rotate",
            "GET /lab/cookie",
            "GET /lab/users/<id>/profile",
            "GET /lab/timing?id=1",
        ):
            self.assertIn(expected, endpoints)

    def test_csrf_rotate_cookie_and_path_endpoints(self) -> None:
        # Verify rotating CSRF token is fresh on each GET and single-use on POST.
        def _fetch_token() -> str:
            with urllib.request.urlopen(f"{self.base}/lab/csrf-rotate", timeout=5) as resp:
                html = resp.read().decode("utf-8")
            match = re.search(r'name="user_token"\s+value="([^"]+)"', html)
            self.assertIsNotNone(match)
            return match.group(1)

        tok1 = _fetch_token()
        tok2 = _fetch_token()
        self.assertNotEqual(tok1, tok2)
        body = urllib.parse.urlencode({"user_token": tok1, "id": "1"}).encode("utf-8")
        req1 = urllib.request.Request(
            f"{self.base}/lab/csrf-rotate",
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req1, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
        # Replaying the consumed token must be rejected with 403.
        req_replay = urllib.request.Request(
            f"{self.base}/lab/csrf-rotate",
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req_replay, timeout=5)
        self.assertEqual(ctx.exception.code, 403)

        # CLI scan with --csrf-rotate succeeds and detects SQLi.
        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/csrf-rotate", "--method", "POST",
            "--content-type", "form", "--data", "id=1",
            "--csrf-field", "user_token", "--csrf-rotate",
            "--params", "form:id", "--context", "single_quote",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")

        # Cookie injection point: cookie:pref_id
        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/cookie",
            "--header", "Cookie: session=keep_me; pref_id=1",
            "--params", "cookie:pref_id", "--context", "single_quote",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")
        self.assertNotIn("keep_me", json.dumps(data))
        self.assertEqual(
            data["summaries"][0]["observations"][0]["evidence"]["location"], "cookie"
        )

        # Path segment injection point: path:2 (/lab/users/<id>/profile)
        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/users/1/profile",
            "--params", "path:2", "--context", "single_quote",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(data["summaries"][0]["status"], "likely")
        self.assertEqual(data["summaries"][0]["parameter"], "path:2")

    def test_timing_blind_endpoint_detects_potential(self) -> None:
        code, _, data = self._run_cli([
            "--url", f"{self.base}/lab/timing?id=1",
            "--params", "id", "--context", "single_quote",
        ])
        self.assertEqual(code, 0)
        summary = data["summaries"][0]
        self.assertEqual(summary["status"], "potential")
        timing = (summary.get("evidence_summary") or {}).get("timing")
        self.assertIsInstance(timing, dict)
        self.assertTrue(
            any(case.get("unusual") for case in (timing.get("per_case") or {}).values())
        )

    def test_batch_file_3_targets_and_offline_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "out"
            out_dir.mkdir()

            # Rewrite lab/requests/batch_demo.json and nested_json.http to the ephemeral lab port.
            nested_raw = (
                Path("lab/requests/nested_json.http")
                .read_bytes()
                .replace(b"127.0.0.1:8080", f"127.0.0.1:{self.port}".encode("ascii"))
            )
            (tmp_path / "nested_json.http").write_bytes(nested_raw)

            manifest_text = (
                Path("lab/requests/batch_demo.json")
                .read_text(encoding="utf-8")
                .replace("127.0.0.1:8080", f"127.0.0.1:{self.port}")
            )
            batch_path = tmp_path / "batch_demo.json"
            batch_path.write_text(manifest_text, encoding="utf-8")

            buf = io.StringIO()
            with mock.patch.object(cli, "_setup_logging"), contextlib.redirect_stdout(buf):
                code = cli.main([
                    "--batch-file", str(batch_path),
                    "--batch-max-requests", "600",
                    "--output-dir", str(out_dir),
                ])
            self.assertEqual(code, 0, buf.getvalue())

            batch_reports = list(out_dir.glob("batch_*.json"))
            self.assertEqual(len(batch_reports), 1)
            batch_data = json.loads(batch_reports[0].read_text(encoding="utf-8"))
            self.assertEqual(batch_data["state"], "completed")
            self.assertEqual(batch_data["total_targets"], 3)
            self.assertEqual(batch_data["completed_targets"], 3)
            self.assertEqual(batch_data["rejected_targets"], 0)
            self.assertEqual(batch_data["failed_targets"], 0)

            by_label = {t["label"]: t for t in batch_data["targets"]}
            self.assertEqual(by_label["lab-query-vuln"]["overall_status"], "likely")
            self.assertEqual(by_label["lab-safe-control"]["overall_status"], "not_detected")
            self.assertEqual(by_label["lab-nested-json-import"]["overall_status"], "likely")

            vuln_report = out_dir / by_label["lab-query-vuln"]["report_json"]
            safe_report = out_dir / by_label["lab-safe-control"]["report_json"]
            self.assertTrue(vuln_report.is_file())
            self.assertTrue(safe_report.is_file())

            # Offline --diff: vuln (likely) -> safe (not_detected) => resolved.
            diff_buf = io.StringIO()
            with mock.patch.object(cli, "_setup_logging"), contextlib.redirect_stdout(diff_buf):
                diff_code = cli.main(["--diff", str(vuln_report), str(safe_report)])
            self.assertEqual(diff_code, 0)
            self.assertIn("resolved", diff_buf.getvalue())

            # Reverse --diff: safe (not_detected) -> vuln (likely) => regressed.
            rev_buf = io.StringIO()
            with mock.patch.object(cli, "_setup_logging"), contextlib.redirect_stdout(rev_buf):
                rev_code = cli.main(["--diff", str(safe_report), str(vuln_report)])
            self.assertEqual(rev_code, 0)
            self.assertIn("regressed", rev_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
