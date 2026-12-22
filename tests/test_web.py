"""Offline unit and HTTP API tests for SQli_Scanner Web UI."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from core.models import HttpResponse
from web.server import create_server
from web.service import ReportError, ReportStore, ScanRunner, ScanValidationError


def _sample_report(status: str = "likely", url: str = "http://192.168.2.129/dvwa/vulnerabilities/sqli/?id=1") -> dict:
    return {
        "generated_at": "2026-12-08T16:04:00+00:00",
        "baseline": {
            "median_time": 0.011,
            "mad_time": 0.001,
            "max_time": 0.015,
            "median_response_length": 4200.0,
            "status_codes": [200],
            "similarity_scores": [1.0, 1.0],
            "is_dynamic": False,
            "is_stable": True,
        },
        "summaries": [
            {
                "parameter": "id",
                "status": status,
                "confidence_notes": ["new mysql error across 2 test case(s)"],
                "evidence_summary": {
                    "new_errors": {"mysql": ["err_quote_single", "err_paren"]},
                },
                "observations": [
                    {
                        "test_id": "err_quote_single",
                        "parameter": "id",
                        "technique": "error",
                        "timestamp": "2026-12-08T16:03:42+00:00",
                        "iteration": 1,
                        "response": {
                            "url": url,
                            "status_code": 200,
                            "response_length": 161,
                            "response_time": 0.01,
                            "redirect_location": None,
                            "attempt": 1,
                            "error": None,
                            "headers": {"Set-Cookie": "***REDACTED***"},
                            "body_hash": "abc123",
                        },
                        "baseline_reference": "status=[200] len_med=4200 stable=True",
                        "evidence": {"payload": "1'", "name": "single quote"},
                    }
                ],
            }
        ],
    }


class TestReportStore(unittest.TestCase):
    def test_lists_valid_and_skips_malformed_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "scan_20261208_100000.json").write_text(
                json.dumps(_sample_report("not_detected")), encoding="utf-8"
            )
            (out / "scan_20261208_120000.json").write_text(
                json.dumps(_sample_report("likely")), encoding="utf-8"
            )
            (out / "scan_20261208_120000.csv").write_text(
                "timestamp,parameter\n", encoding="utf-8"
            )
            (out / "broken.json").write_text("{not valid json", encoding="utf-8")

            store = ReportStore(out)
            items = store.list_reports()
            self.assertEqual(len(items), 2)
            self.assertEqual(items[0]["filename"], "scan_20261208_120000.json")
            self.assertEqual(items[0]["overall_status"], "likely")
            self.assertTrue(items[0]["has_csv"])
            self.assertFalse(items[1]["has_csv"])

    def test_blocks_path_traversal_and_bad_extensions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ReportStore(tmp)
            for bad in ("../cookie.txt", "a/b.json", "scan.txt", "..\\secret.json"):
                with self.assertRaises(ReportError) as ctx:
                    store.get_report(bad)
                self.assertEqual(ctx.exception.status_code, 400)

    def test_malformed_json_raises_422(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "bad.json").write_text("{broken", encoding="utf-8")
            store = ReportStore(tmp)
            with self.assertRaises(ReportError) as ctx:
                store.get_report("bad.json")
            self.assertEqual(ctx.exception.status_code, 422)


class TestScanRunner(unittest.TestCase):
    def test_rejects_out_of_scope_url_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = ScanRunner(output_dir=tmp, project_root=tmp)
            with self.assertRaises(ScanValidationError) as ctx:
                runner.start(
                    {
                        "url": "https://example.com/search?id=1",
                        "params": ["id"],
                        "mode": "dry_run",
                    }
                )
            self.assertEqual(ctx.exception.code, "scope_rejected")

    def test_direct_cookie_string_applied_and_never_exposed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = ScanRunner(output_dir=tmp, project_root=tmp)

            # Invalid cookie string rejected cleanly
            with self.assertRaises(ScanValidationError) as ctx:
                runner.start(
                    {
                        "url": "http://192.168.1.50/app/?id=1",
                        "params": ["id"],
                        "mode": "dry_run",
                        "cookie_string": "not_a_valid_cookie",
                    }
                )
            self.assertEqual(ctx.exception.code, "invalid_cookie")

            seen_cookies: list[dict[str, str]] = []

            def fake_get(self_req, url: str, **_kwargs) -> HttpResponse:
                self_req._check_budget()
                self_req.stats.sent += 1
                seen_cookies.append(self_req.session.cookies.get_dict())
                body = "<html>OK</html>"
                return HttpResponse(
                    url=url,
                    status_code=200,
                    headers={"Content-Type": "text/html"},
                    body=body,
                    response_length=len(body),
                    response_time=0.01,
                )

            with mock.patch("core.requester.Requester.get", new=fake_get):
                job = runner.start(
                    {
                        "url": "http://192.168.1.50/app/?id=1",
                        "params": ["id"],
                        "mode": "dry_run",
                        "cookie_string": "Cookie: PHPSESSID=topsecret999; security=low",
                        "delay": 0.0,
                    }
                )
                for _ in range(50):
                    st = runner.get_status()
                    if st["state"] != "running":
                        break
                    time.sleep(0.02)

            self.assertEqual(st["state"], "completed")
            self.assertTrue(len(seen_cookies) >= 1)
            self.assertEqual(seen_cookies[0].get("PHPSESSID"), "topsecret999")
            self.assertEqual(seen_cookies[0].get("security"), "low")
            # Ensure raw secret never leaks in job status JSON
            serialized = json.dumps(st, ensure_ascii=False)
            self.assertNotIn("topsecret999", serialized)
            self.assertIn("2 khóa", st["cookie_label"])

    def test_dry_run_and_full_scan_with_mocked_http(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            out.mkdir()
            runner = ScanRunner(output_dir=out, project_root=tmp)

            def fake_get(self_req, url: str, **_kwargs) -> HttpResponse:
                self_req._check_budget()
                self_req.stats.sent += 1
                body = "<html><body>Record #1 OK</body></html>"
                if "%27" in url or "'" in url:
                    body = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
                return HttpResponse(
                    url=url,
                    status_code=200,
                    headers={"Content-Type": "text/html", "Set-Cookie": "secret=123"},
                    body=body,
                    response_length=len(body),
                    response_time=0.012,
                )

            with mock.patch("core.requester.Requester.get", new=fake_get):
                # 1. Dry-run
                job = runner.start(
                    {
                        "url": "http://192.168.1.50/app/?id=1&Submit=Submit",
                        "params": ["id"],
                        "mode": "dry_run",
                        "delay": 0.0,
                        "max_requests": 20,
                    }
                )
                self.assertEqual(job["state"], "running")
                for _ in range(50):
                    st = runner.get_status()
                    if st["state"] != "running":
                        break
                    time.sleep(0.02)
                self.assertEqual(st["state"], "completed")
                self.assertTrue(st["dry_run_result"]["is_stable"])
                self.assertIsNone(st["report_filename"])

                # 2. Full scan
                runner.start(
                    {
                        "url": "http://192.168.1.50/app/?id=1&Submit=Submit",
                        "params": ["id"],
                        "mode": "full",
                        "delay": 0.0,
                        "max_requests": 50,
                    }
                )
                for _ in range(100):
                    st = runner.get_status()
                    if st["state"] != "running":
                        break
                    time.sleep(0.02)
                self.assertEqual(st["state"], "completed")
                self.assertIsNotNone(st["report_filename"])
                saved = out / st["report_filename"]
                self.assertTrue(saved.is_file())
                # Verify cookie redaction preserved and SQL error excerpt captured
                saved_text = saved.read_text(encoding="utf-8")
                self.assertNotIn("secret=123", saved_text)
                self.assertIn("***REDACTED***", saved_text)
                self.assertIn("response_excerpt", saved_text)
                self.assertIn("You have an error in your SQL syntax", saved_text)


class TestWebServerAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.results = self.root / "results"
        self.results.mkdir()
        (self.root / "cookie.txt").write_text("PHPSESSID=supersecretcookie", encoding="utf-8")
        (self.results / "scan_20261208_160400.json").write_text(
            json.dumps(_sample_report("likely")), encoding="utf-8"
        )
        (self.results / "scan_20261208_160400.csv").write_text(
            "timestamp,parameter,status\n2026-12-08,id,likely\n", encoding="utf-8"
        )
        self.server = create_server(
            "127.0.0.1", 0, output_dir=self.results, project_root=self.root
        )
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2)
        self._tmp.cleanup()

    def _get(self, path: str):
        with urlopen(self.base + path) as resp:
            return resp.status, dict(resp.headers), resp.read()

    def test_index_and_security_headers(self) -> None:
        status, headers, body = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn(b"SQli_Scanner", body)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertIn("default-src 'self'", headers.get("Content-Security-Policy", ""))

    def test_meta_does_not_leak_cookie_contents(self) -> None:
        status, _headers, body = self._get("/api/meta")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertNotIn("supersecretcookie", text)
        data = json.loads(text)
        self.assertIn("cookie.txt", data["cookie_files"])
        self.assertIn("192.168.0.0/16", data["allowed_cidrs"])

    def test_reports_list_detail_and_download(self) -> None:
        status, _h, body = self._get("/api/reports")
        self.assertEqual(status, 200)
        listing = json.loads(body)
        self.assertEqual(len(listing["reports"]), 1)

        status, _h, detail_body = self._get("/api/reports/scan_20261208_160400.json")
        self.assertEqual(status, 200)
        detail = json.loads(detail_body)
        self.assertEqual(detail["filename"], "scan_20261208_160400.json")
        self.assertGreater(detail["timing_threshold_default"], 0.75)

        status, dl_headers, csv_bytes = self._get(
            "/api/reports/scan_20261208_160400.json/download?format=csv"
        )
        self.assertEqual(status, 200)
        self.assertIn("attachment", dl_headers.get("Content-Disposition", ""))
        self.assertIn(b"timestamp,parameter,status", csv_bytes)

    def test_post_scan_rejects_out_of_scope_with_400(self) -> None:
        req = Request(
            self.base + "/api/scan",
            data=json.dumps(
                {
                    "url": "https://example.com/?id=1",
                    "params": ["id"],
                    "mode": "dry_run",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as ctx:
            urlopen(req)
        try:
            self.assertEqual(ctx.exception.code, 400)
            payload = json.loads(ctx.exception.read().decode("utf-8"))
            self.assertEqual(payload["code"], "scope_rejected")
        finally:
            ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
