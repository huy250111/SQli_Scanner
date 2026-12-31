"""Tests for V2 scan runner options, POST/CSRF/header, cookie path, meta."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import config
from core.models import HttpResponse
from web.service import (
    ScanRunner,
    ScanValidationError,
    get_scope_policy_snapshot,
)


class TestScanRunnerV2(unittest.TestCase):
    def _fake_request(self, calls: list[dict], *, csrf_body: str | None = None, body: str = "<html>OK</html>"):
        def fake_request(self_req, method: str, url: str, **kwargs):
            self_req._check_budget()
            self_req.stats.sent += 1
            calls.append(
                {
                    "method": method,
                    "url": url,
                    "headers": kwargs.get("headers"),
                    "data": kwargs.get("data"),
                    "json_body": kwargs.get("json_body"),
                }
            )
            resp_body = csrf_body if (method == "GET" and csrf_body is not None) else body
            return HttpResponse(
                url=url,
                status_code=200,
                headers={},
                body=resp_body,
                response_length=len(resp_body),
                response_time=0.01,
                method=method,
            )

        return fake_request

    def _wait(self, runner: ScanRunner) -> dict:
        for _ in range(300):
            st = runner.get_status()
            if st["state"] != "running":
                return st
            time.sleep(0.01)
        self.fail("scan did not finish in time")

    def test_post_form_scan_with_csrf_context_and_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            out.mkdir()
            runner = ScanRunner(output_dir=out, project_root=tmp)
            calls: list[dict] = []
            csrf_html = (
                '<form><input type="hidden" name="user_token" '
                'value="tok123"></form>'
            )
            with mock.patch(
                "core.requester.Requester.request",
                new=self._fake_request(calls, csrf_body=csrf_html),
            ):
                job = runner.start(
                    {
                        "url": "http://192.168.1.50/app/",
                        "params": ["form:id"],
                        "method": "POST",
                        "content_type": "form",
                        "location": "form",
                        "data": "id=1&Submit=Submit",
                        "csrf_field": "user_token",
                        "context": "single_quote",
                        "dbms": "mysql",
                        "headers": "X-Test: header-value",
                        "mode": "full",
                        "delay": 0.0,
                        "max_requests": 80,
                    }
                )
                self.assertEqual(job["method"], "POST")
                self.assertEqual(job["content_type"], "form")
                self.assertEqual(job["params"], ["form:id"])
                st = self._wait(runner)

            self.assertEqual(st["state"], "completed")
            self.assertEqual(st["method"], "POST")
            self.assertEqual(st["dbms"], "mysql")
            self.assertEqual(st["context"], "single_quote")
            self.assertIsNotNone(st["report_filename"])

            self.assertEqual(calls[0]["method"], "GET")
            self.assertIn("app/", calls[0]["url"])
            post_calls = [c for c in calls if c["method"] == "POST"]
            self.assertGreater(len(post_calls), 5)
            self.assertTrue(
                any(
                    c["data"] and c["data"].get("user_token") == "tok123"
                    for c in post_calls
                )
            )
            self.assertTrue(
                any(c["data"] and c["data"].get("id") == "1'" for c in post_calls)
            )
            self.assertTrue(
                all(
                    (c["headers"] or {}).get("X-Test") == "header-value"
                    for c in post_calls
                )
            )

            saved = json.loads(
                (out / st["report_filename"]).read_text(encoding="utf-8")
            )
            summary = saved["summaries"][0]
            self.assertEqual(summary["parameter"], "form:id")
            observations = summary["observations"]
            self.assertTrue(observations)
            self.assertTrue(all(o["response"]["method"] == "POST" for o in observations))
            self.assertTrue(all(o["location"] == "form" for o in observations))
            self.assertTrue(all(o["context"] == "single_quote" for o in observations))

            csv_path = out / (Path(st["report_filename"]).stem + ".csv")
            csv_header = csv_path.read_text(encoding="utf-8").splitlines()[0]
            self.assertIn("method,location,context", csv_header)

    def test_post_json_body_and_mismatched_location_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            out.mkdir()
            runner = ScanRunner(output_dir=out, project_root=tmp)
            calls: list[dict] = []
            with mock.patch(
                "core.requester.Requester.request", new=self._fake_request(calls)
            ):
                runner.start(
                    {
                        "url": "http://192.168.1.50/api/item",
                        "params": ["json:id"],
                        "method": "POST",
                        "content_type": "json",
                        "location": "json",
                        "data": '{"id": "1", "name": "alice"}',
                        "mode": "dry_run",
                        "delay": 0.0,
                        "max_requests": 20,
                    }
                )
                st = self._wait(runner)
            self.assertEqual(st["state"], "completed")
            self.assertEqual(st["content_type"], "json")
            posts = [c for c in calls if c["method"] == "POST"]
            self.assertTrue(posts)
            self.assertEqual(posts[0]["json_body"], {"id": "1", "name": "alice"})
            self.assertIsNone(posts[0]["data"])

            with self.assertRaises(ScanValidationError) as ctx:
                runner.start(
                    {
                        "url": "http://192.168.1.50/api/item",
                        "params": ["json:id"],
                        "method": "POST",
                        "content_type": "form",
                        "data": "id=1",
                        "location": "json",
                        "mode": "dry_run",
                    }
                )
            self.assertEqual(ctx.exception.code, "target_rejected")

    def test_header_injection_point_runs_full_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            out.mkdir()
            runner = ScanRunner(output_dir=out, project_root=tmp)
            calls: list[dict] = []
            with mock.patch(
                "core.requester.Requester.request", new=self._fake_request(calls)
            ):
                runner.start(
                    {
                        "url": "http://192.168.1.50/app/",
                        "params": ["header:X-Forwarded-For"],
                        "method": "GET",
                        "location": "header",
                        "headers": "X-Forwarded-For: 1.2.3.4",
                        "context": "numeric",
                        "mode": "full",
                        "delay": 0.0,
                        "max_requests": 80,
                    }
                )
                st = self._wait(runner)
            self.assertEqual(st["state"], "completed")
            self.assertEqual(st["params"], ["header:X-Forwarded-For"])
            header_values = {
                (c["headers"] or {}).get("X-Forwarded-For") for c in calls
            }
            self.assertIn("1.2.3.4", header_values)
            self.assertIn("1 AND 1=1", header_values)
            self.assertIn("1 AND 1=2", header_values)
            saved = json.loads((out / st["report_filename"]).read_text(encoding="utf-8"))
            observations = saved["summaries"][0]["observations"]
            self.assertTrue(observations)
            self.assertTrue(all(o["location"] == "header" for o in observations))
            self.assertTrue(all(o["response"]["method"] == "GET" for o in observations))

    def test_invalid_method_location_dbms_context_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = ScanRunner(output_dir=tmp, project_root=tmp)
            base = {
                "url": "http://192.168.1.50/app/?id=1",
                "params": ["id"],
                "mode": "dry_run",
            }
            cases = [
                ("method", "PUT", "invalid_method"),
                ("location", "unknown_loc", "invalid_location"),
                ("dbms", "nosql", "invalid_dbms"),
                ("context", "weird", "invalid_context"),
            ]
            for key, value, code in cases:
                with self.assertRaises(ScanValidationError) as ctx:
                    runner.start({**base, key: value})
                self.assertEqual(ctx.exception.code, code)

            with self.assertRaises(ScanValidationError) as ctx:
                runner.start(
                    {
                        "url": "http://192.168.1.50/app/",
                        "params": ["form:id"],
                        "method": "GET",
                        "location": "form",
                        "mode": "dry_run",
                    }
                )
            self.assertEqual(ctx.exception.code, "target_rejected")

            with self.assertRaises(ScanValidationError) as ctx:
                runner.start({**base, "method": "GET", "data": "id=2"})
            self.assertEqual(ctx.exception.code, "invalid_body")

    def test_cookie_file_outside_project_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            runner = ScanRunner(output_dir=tmp, project_root=tmp)
            secret = Path(outside) / "cookie.txt"
            secret.write_text("PHPSESSID=abc", encoding="utf-8")
            with self.assertRaises(ScanValidationError) as ctx:
                runner.start(
                    {
                        "url": "http://192.168.1.50/app/?id=1",
                        "params": ["id"],
                        "mode": "dry_run",
                        "cookie_file": str(secret),
                    }
                )
            self.assertEqual(ctx.exception.code, "cookie_outside_project")

    def test_cookie_file_inside_project_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            out.mkdir()
            (Path(tmp) / "cookie.txt").write_text(
                "PHPSESSID=insideok; security=low", encoding="utf-8"
            )
            runner = ScanRunner(output_dir=out, project_root=Path(tmp))
            calls: list[dict] = []
            seen_cookies: list[dict] = []

            def fake_request(self_req, method, url, **kwargs):
                seen_cookies.append(self_req.session.cookies.get_dict())
                return self._fake_request(calls)(self_req, method, url, **kwargs)

            with mock.patch(
                "core.requester.Requester.request", new=fake_request
            ):
                runner.start(
                    {
                        "url": "http://192.168.1.50/app/?id=1",
                        "params": ["id"],
                        "mode": "dry_run",
                        "cookie_file": "cookie.txt",
                        "delay": 0.0,
                        "max_requests": 20,
                    }
                )
                st = self._wait(runner)
            self.assertEqual(st["state"], "completed")
            self.assertEqual(seen_cookies[0].get("PHPSESSID"), "insideok")
            serialized = json.dumps(st, ensure_ascii=False)
            self.assertNotIn("insideok", serialized)
            self.assertIn("cookie.txt", serialized)

    def test_meta_exposes_v2_options_and_defaults(self) -> None:
        meta = get_scope_policy_snapshot()
        self.assertEqual(meta["allowed_methods"], ["GET", "POST"])
        self.assertIn("header", meta["injection_locations"])
        self.assertIn("oracle", meta["payload_profiles"])
        self.assertIn("paren", meta["payload_contexts"])
        self.assertEqual(meta["defaults"]["method"], "GET")
        self.assertEqual(meta["defaults"]["max_requests"], config.MAX_REQUESTS_PER_SCAN)


if __name__ == "__main__":
    unittest.main()
