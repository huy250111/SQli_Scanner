"""Tests for V3 Web API: schema hardening, meta, csrf_rotate, scan_meta, diff, and batch."""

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

import config
from core.models import HttpResponse
from web.server import create_server
from web.service import (
    BatchScanRunner,
    ReportError,
    ReportStore,
    ScanConflictError,
    ScanRunner,
    ScanValidationError,
    get_scope_policy_snapshot,
)


def _valid_report(
    status: str = "not_detected",
    *,
    param: str = "id",
    median_time: float = 0.012,
    generated_at: str = "2026-12-31T10:00:00+00:00",
) -> dict:
    ev = {"new_errors": {"mysql": ["err_quote_single"]}} if status == "likely" else {}
    return {
        "generated_at": generated_at,
        "baseline": {
            "median_time": median_time,
            "mad_time": 0.001,
            "max_time": median_time + 0.005,
            "median_response_length": 1000.0,
            "status_codes": [200],
            "similarity_scores": [1.0, 1.0],
            "is_dynamic": False,
            "is_stable": True,
        },
        "summaries": [
            {
                "parameter": param,
                "status": status,
                "confidence_notes": [f"status={status}"],
                "evidence_summary": ev,
                "observations": [
                    {
                        "test_id": "err_quote_single",
                        "parameter": param,
                        "technique": "error",
                        "timestamp": generated_at,
                        "iteration": 1,
                        "response": {
                            "url": "http://192.168.1.50/app/?id=1",
                            "method": "GET",
                            "status_code": 200,
                            "response_length": 1000,
                            "response_time": median_time,
                            "redirect_location": None,
                            "attempt": 1,
                            "error": None,
                            "headers": {},
                            "body_hash": "deadbeef",
                        },
                        "baseline_reference": "status=[200]",
                        "evidence": {},
                    }
                ],
            }
        ],
    }


def _http_json(url: str, *, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestSchemaHardening(unittest.TestCase):
    def test_malformed_nested_summaries_and_baseline_types_skipped_and_422(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "valid.json").write_text(
                json.dumps(_valid_report("not_detected")), encoding="utf-8"
            )
            bad_cases = {
                "bad_summary_str.json": {
                    "baseline": {"median_time": 0.01},
                    "summaries": ["bad"],
                },
                "bad_median_str.json": {
                    "baseline": {"median_time": "bad"},
                    "summaries": [],
                },
                "bad_median_bool.json": {
                    "baseline": {"median_time": True},
                    "summaries": [],
                },
                "bad_obs_type.json": {
                    "baseline": {"median_time": 0.01},
                    "summaries": [{"parameter": "id", "observations": "not_a_list"}],
                },
                "bad_obs_item.json": {
                    "baseline": {"median_time": 0.01},
                    "summaries": [{"parameter": "id", "observations": ["bad"]}],
                },
                "bad_resp_type.json": {
                    "baseline": {"median_time": 0.01},
                    "summaries": [{"parameter": "id", "observations": [{"response": "nope"}]}],
                },
            }
            for fname, doc in bad_cases.items():
                (out / fname).write_text(json.dumps(doc), encoding="utf-8")

            # Batch summary JSON should also be skipped gracefully by list_reports.
            (out / "batch_20261231_100000_000.json").write_text(
                json.dumps({"batch_id": "abc1234567", "targets": []}), encoding="utf-8"
            )

            store = ReportStore(out)
            items = store.list_reports()
            self.assertEqual([i["filename"] for i in items], ["valid.json"])

            for fname in bad_cases:
                with self.subTest(fname=fname):
                    with self.assertRaises(ReportError) as ctx:
                        store.get_report(fname)
                    self.assertEqual(ctx.exception.status_code, 422)
                    self.assertEqual(ctx.exception.code, "invalid_schema")


class TestMetaAndScanV3(unittest.TestCase):
    def test_meta_snapshot_exposes_v3_fields(self) -> None:
        meta = get_scope_policy_snapshot()
        self.assertEqual(meta["injection_locations"], list(config.INJECTION_LOCATIONS))
        self.assertFalse(meta["defaults"]["csrf_rotate"])
        expected_targets = int(getattr(config, "MAX_BATCH_TARGETS", 20))
        expected_reqs = int(getattr(config, "MAX_BATCH_TOTAL_REQUESTS", 2000))
        self.assertEqual(meta["max_batch_targets"], expected_targets)
        self.assertEqual(meta["max_batch_total_requests"], expected_reqs)
        self.assertEqual(meta["batch_limits"]["max_batch_targets"], expected_targets)
        self.assertEqual(meta["batch_limits"]["max_batch_total_requests"], expected_reqs)

    def test_scan_csrf_rotate_validation_and_scan_meta_written(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "results"
            out.mkdir()
            runner = ScanRunner(output_dir=out, project_root=tmp)

            for bad_val in ("true", 1, []):
                with self.assertRaises(ScanValidationError) as ctx:
                    runner.start(
                        {
                            "url": "http://192.168.1.50/app/?id=1",
                            "params": ["id"],
                            "mode": "dry_run",
                            "csrf_rotate": bad_val,
                        }
                    )
                self.assertEqual(ctx.exception.code, "invalid_csrf_rotate")

            def fake_request(self_req, method: str, url: str, **kwargs):
                self_req._check_budget()
                self_req.stats.sent += 1
                body = '<form><input type="hidden" name="user_token" value="tok1"></form>'
                return HttpResponse(
                    url=url,
                    status_code=200,
                    headers={},
                    body=body,
                    response_length=len(body),
                    response_time=0.01,
                    method=method,
                )

            with mock.patch("core.requester.Requester.request", new=fake_request):
                job = runner.start(
                    {
                        "url": "http://192.168.1.50/app/",
                        "params": ["form:id"],
                        "method": "POST",
                        "content_type": "form",
                        "location": "form",
                        "data": "id=1",
                        "csrf_field": "user_token",
                        "csrf_rotate": True,
                        "mode": "full",
                        "delay": 0.0,
                        "max_requests": 40,
                    }
                )
                self.assertTrue(job["csrf_rotate"])
                for _ in range(300):
                    st = runner.get_status()
                    if st["state"] != "running":
                        break
                    time.sleep(0.01)

            self.assertEqual(st["state"], "completed")
            self.assertTrue(st["csrf_rotate"])
            self.assertIsNotNone(st["report_filename"])
            saved = json.loads((out / st["report_filename"]).read_text(encoding="utf-8"))
            self.assertIn("meta", saved)
            meta = saved["meta"]
            self.assertEqual(meta["method"], "POST")
            self.assertEqual(meta["content_type"], "form")
            self.assertEqual(meta["request_budget"], 40)
            self.assertIn("baseline", meta["completed_phases"])
            self.assertIsNone(meta["batch_id"])


class TestWebServerV3Endpoints(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.out = Path(self._tmp.name) / "results"
        self.out.mkdir()
        self.server = create_server(
            "127.0.0.1", 0, output_dir=self.out, project_root=self._tmp.name
        )
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._thread.join(timeout=2)
        self._tmp.cleanup()

    def test_diff_endpoint_success_and_error_codes(self) -> None:
        (self.out / "a.json").write_text(
            json.dumps(_valid_report("not_detected", median_time=0.01)),
            encoding="utf-8",
        )
        (self.out / "b.json").write_text(
            json.dumps(_valid_report("likely", median_time=0.05)),
            encoding="utf-8",
        )
        (self.out / "broken.json").write_text(
            json.dumps({"baseline": {"median_time": "bad"}, "summaries": []}),
            encoding="utf-8",
        )

        code, body = _http_json(f"{self.base_url}/api/reports/diff?base=a.json&target=b.json")
        self.assertEqual(code, 200)
        self.assertEqual(body["base_filename"], "a.json")
        self.assertEqual(body["target_filename"], "b.json")
        self.assertEqual(body["summary_counts"]["regressed"], 1)
        self.assertEqual(body["parameters"][0]["change"], "regressed")

        # Missing params -> 400
        code, body = _http_json(f"{self.base_url}/api/reports/diff?base=a.json")
        self.assertEqual(code, 400)
        self.assertEqual(body["code"], "missing_diff_params")

        # Path traversal -> 400
        code, body = _http_json(f"{self.base_url}/api/reports/diff?base=../secret.json&target=b.json")
        self.assertEqual(code, 400)
        self.assertEqual(body["code"], "invalid_filename")

        # Missing file -> 404
        code, body = _http_json(f"{self.base_url}/api/reports/diff?base=a.json&target=missing.json")
        self.assertEqual(code, 404)
        self.assertEqual(body["code"], "not_found")

        # Malformed report -> 422
        code, body = _http_json(f"{self.base_url}/api/reports/diff?base=a.json&target=broken.json")
        self.assertEqual(code, 422)
        self.assertEqual(body["code"], "invalid_schema")

    def test_batch_endpoints_validation_conflict_run_and_cancel(self) -> None:
        # Initial status is idle
        code, st = _http_json(f"{self.base_url}/api/batch/status")
        self.assertEqual(code, 200)
        self.assertEqual(st["state"], "idle")

        # Cancel when idle -> 409
        code, err = _http_json(f"{self.base_url}/api/batch/cancel", method="POST", body={})
        self.assertEqual(code, 409)
        self.assertEqual(err["code"], "no_active_batch")

        # Empty targets -> 400
        code, err = _http_json(f"{self.base_url}/api/batch", method="POST", body={"targets": []})
        self.assertEqual(code, 400)
        self.assertEqual(err["code"], "missing_targets")

        # Too many targets -> 400
        max_targets = int(getattr(config, "MAX_BATCH_TARGETS", 20))
        code, err = _http_json(
            f"{self.base_url}/api/batch",
            method="POST",
            body={"targets": [{"url": "http://192.168.1.50/?id=1", "params": ["id"]}] * (max_targets + 1)},
        )
        self.assertEqual(code, 400)
        self.assertEqual(err["code"], "too_many_targets")

        # Bad budget -> 400
        code, err = _http_json(
            f"{self.base_url}/api/batch",
            method="POST",
            body={
                "targets": [{"url": "http://192.168.1.50/?id=1", "params": ["id"]}],
                "max_total_requests": True,
            },
        )
        self.assertEqual(code, 400)
        self.assertEqual(err["code"], "invalid_budget")

        # Run a real batch through core.batch.run_batch with mocked Requester.request
        def fake_request(self_req, method: str, url: str, **kwargs):
            self_req._check_budget()
            self_req.stats.sent += 1
            body = "<html>OK</html>"
            return HttpResponse(
                url=url,
                status_code=200,
                headers={},
                body=body,
                response_length=len(body),
                response_time=0.005,
                method=method,
            )

        with mock.patch("core.requester.Requester.request", new=fake_request):
            code, job = _http_json(
                f"{self.base_url}/api/batch",
                method="POST",
                body={
                    "targets": [
                        {
                            "url": "http://192.168.1.50/a?id=1",
                            "params": ["id"],
                            "dry_run": True,
                            "delay": 0.0,
                            "cookie_string": "PHPSESSID=supersecretcookie999",
                        },
                        {
                            "url": "https://example.com/blocked?id=1",
                            "params": ["id"],
                            "dry_run": True,
                        },
                    ],
                    "max_total_requests": 100,
                },
            )
            self.assertEqual(code, 202)
            self.assertEqual(job["state"], "running")

            final = job
            for _ in range(300):
                _, final = _http_json(f"{self.base_url}/api/batch/status")
                if final["state"] != "running":
                    break
                time.sleep(0.01)

        self.assertEqual(final["state"], "completed")
        self.assertEqual(final["total_targets"], 2)
        self.assertEqual(final["targets"][0]["status"], "completed")
        self.assertIsNotNone(final["targets"][0]["report_filename"])
        self.assertEqual(final["targets"][1]["status"], "rejected")
        self.assertIsNotNone(final["batch_report_filename"])
        # Ensure sensitive cookie value never leaks into status JSON
        self.assertNotIn("supersecretcookie999", json.dumps(final))

    def test_batch_conflict_and_cancel_while_running(self) -> None:
        started = threading.Event()
        release = threading.Event()

        def fake_run_batch(targets, *, output_dir=None, max_total_requests=2000, project_root=None, cancel_event=None, on_progress=None):
            started.set()
            while not release.is_set():
                if cancel_event is not None and cancel_event.is_set():
                    return {
                        "batch_id": "b1",
                        "state": "cancelled",
                        "requests_used": 2,
                        "targets": [
                            {"index": 0, "target_url": "http://192.168.1.50/a?id=1", "status": "cancelled", "requests_sent": 2}
                        ],
                    }
                time.sleep(0.01)
            return {"batch_id": "b1", "state": "completed", "requests_used": 2, "targets": []}

        with mock.patch("core.batch.run_batch", side_effect=fake_run_batch):
            code, job = _http_json(
                f"{self.base_url}/api/batch",
                method="POST",
                body={"targets": [{"url": "http://192.168.1.50/a?id=1", "params": ["id"]}]},
            )
            self.assertEqual(code, 202)
            self.assertTrue(started.wait(timeout=2.0))

            # Second start while active -> 409
            code, err = _http_json(
                f"{self.base_url}/api/batch",
                method="POST",
                body={"targets": [{"url": "http://192.168.1.50/a?id=1", "params": ["id"]}]},
            )
            self.assertEqual(code, 409)
            self.assertEqual(err["code"], "batch_busy")

            # Cancel while running -> 200
            code, cjob = _http_json(f"{self.base_url}/api/batch/cancel", method="POST", body={})
            self.assertEqual(code, 200)

            final = cjob
            for _ in range(200):
                _, final = _http_json(f"{self.base_url}/api/batch/status")
                if final["state"] != "running":
                    break
                time.sleep(0.01)
            self.assertEqual(final["state"], "cancelled")


if __name__ == "__main__":
    unittest.main()
