"""Offline CLI/service/API/report parity for expanded request inputs."""

from __future__ import annotations

import base64
import contextlib
import csv
import io
import http.client
import json
import logging
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import main as cli
from core.models import BaselineResult, CheckObservation, DetectionSummary, HttpResponse
from core.requester import Requester
from core.redaction import collect_sensitive_values
from reports import report
from web import server, service


SECRET = "synthetic-import-sentinel-73"
RAW = (
    b"GET http://192.168.1.50/app/?id=1&token=" + SECRET.encode() + b" HTTP/1.1\r\n"
    b"Host: 192.168.1.50\r\nCookie: session=" + SECRET.encode() + b"\r\n"
    b"Authorization: Bearer " + SECRET.encode() + b"\r\n\r\n"
)


def imported(**extra):
    return {"request_base64": base64.b64encode(RAW).decode("ascii"), **extra}


def baseline():
    return BaselineResult([], 0.1, 0.01, 0.12, 2.0, {200}, [1.0], False, True)


class TestInputOptions(unittest.TestCase):
    def test_service_retains_empty_json_root_array(self):
        options = service._build_scan_options({
            "url": "http://192.168.1.50/", "method": "POST", "json_data": [],
        })
        self.assertEqual(options["content_type"], "json")
        self.assertEqual(options["template"].json_body, [])

    def test_cli_web_use_same_import_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.http"
            path.write_bytes(RAW)
            args = cli._parse_args(["--request-file", str(path), "--params", "id"])
            template = cli._build_template(args)
        options = service._build_scan_options(imported())
        self.assertEqual(template.build(), options["template"].build())
        self.assertNotIn("Cookie", template.headers)
        self.assertNotIn("Authorization", template.headers)

    def test_import_conflicts_rejected_before_scope_or_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = service.ScanRunner(output_dir=tmp)
            for field, value in (("url", ""), ("headers", {}), ("cookie_file", ""),
                                 ("cookie_string", ""), ("method", "GET")):
                with self.subTest(field=field), mock.patch.object(service.scope, "validate_url") as validate, \
                        mock.patch.object(service.threading, "Thread") as thread:
                    with self.assertRaises(service.ScanValidationError):
                        runner.start(imported(params=["id"], **{field: value}))
                    validate.assert_not_called()
                    thread.assert_not_called()

    def test_import_scope_rejected_before_worker(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = service.ScanRunner(output_dir=tmp)
            with mock.patch.object(service.scope, "validate_url", side_effect=service.scope.ScopeError("blocked")), \
                    mock.patch.object(service.threading, "Thread") as thread:
                with self.assertRaises(service.ScanValidationError) as caught:
                    runner.start(imported(params=["id"]))
            self.assertEqual(caught.exception.code, "scope_rejected")
            thread.assert_not_called()

    def test_import_status_and_worker_errors_are_scrubbed(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = service.ScanRunner(output_dir=tmp)
            with mock.patch.object(service.scope, "validate_url"), \
                    mock.patch.object(service, "_CancellableRequester") as factory, \
                    mock.patch.object(service.baseline_mod, "collect", side_effect=RuntimeError(SECRET)):
                started = runner.start(imported(params=["id"]))
                runner._thread.join(timeout=2)
                status = runner.get_status()
            self.assertEqual(status["state"], "failed")
            self.assertNotIn(SECRET, json.dumps([started, status]))
            factory.return_value.session.close.assert_called_once()

    def test_import_validation_options_do_not_echo_secret(self):
        for key in ("location", "dbms", "context"):
            with self.subTest(key=key), self.assertRaises(service.ScanValidationError) as caught:
                service._build_scan_options(imported(**{key: SECRET}))
            self.assertNotIn(SECRET, str(caught.exception))

    def test_custom_payload_validation_error_scrubs_import_credentials(self):
        with self.assertRaises(service.ScanValidationError) as caught:
            service._build_scan_options(imported(custom_payloads=[SECRET + "x" * 300]))
        self.assertEqual(caught.exception.code, "invalid_payload")
        self.assertNotIn(SECRET, str(caught.exception))

    def test_service_import_uses_template_once_and_scrubs_scope_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = service.ScanRunner(output_dir=tmp)
            with mock.patch.object(service, "build_template", wraps=service.build_template) as build, \
                    mock.patch.object(service.scope, "validate_url", side_effect=service.scope.ScopeError(SECRET)):
                with self.assertRaises(service.ScanValidationError) as caught:
                    runner.start(imported(params=["id"]))
            self.assertEqual(build.call_count, 1)
            self.assertNotIn(SECRET, str(caught.exception))


    def test_status_tokens_do_not_corrupt_fixed_metadata_or_generated_identifiers(self):
        tokens = ("completed", "dry_run", "GET", "form", "auto", "done", "likely", "scan", "2026", "abc")
        state = service.ScanJobState(
            job_id="abc123def0", state="completed", mode="dry_run", method="GET",
            content_type="form", dbms="auto", context="auto", phase="done",
            started_at="2026-01-01T00:00:00+00:00", finished_at="2026-01-01T00:00:01+00:00",
            report_filename="scan_20260101_000001_001.json",
            summaries_brief=[{"parameter": "id", "status": "likely", "confidence_notes": ["likely"]}],
            dry_run_result={"is_stable": True, "median_time": 0.1, "status_codes": [200]},
            error="completed likely scan", events=[{"time": "2026-01-01T00:00:00+00:00", "message": "completed likely"}],
            sensitive_values=tokens,
        )
        data = state.to_dict()
        for key in ("state", "mode", "method", "content_type", "dbms", "context", "phase",
                    "job_id", "started_at", "finished_at", "report_filename"):
            self.assertEqual(data[key], getattr(state, key))
        self.assertEqual(data["summaries_brief"][0]["status"], "likely")
        self.assertEqual(data["summaries_brief"][0]["confidence_notes"], ["***REDACTED***"])
        self.assertEqual(data["dry_run_result"], state.dry_run_result)
        self.assertEqual(data["events"][0]["time"], "2026-01-01T00:00:00+00:00")
        self.assertNotIn("completed", data["error"])
        self.assertNotIn("likely", data["events"][0]["message"])
        invalid = service.ScanJobState(state=SECRET, method=SECRET, report_filename=SECRET,
                                       job_id=SECRET, sensitive_values=(SECRET,)).to_dict()
        self.assertNotIn(SECRET, json.dumps(invalid))


class TestRequestPreview(unittest.TestCase):
    def _post(self, payload):
        handler = server.ScannerRequestHandler.__new__(server.ScannerRequestHandler)
        handler.path = "/api/request/preview"
        handler.server = SimpleNamespace(scan_runner=mock.Mock())
        handler._read_json_body = mock.Mock(return_value=payload)
        handler._send_json = mock.Mock()
        handler.do_POST()
        return handler

    def test_preview_route_is_offline_scrubbed_and_does_not_start_scan(self):
        with mock.patch.object(service.scope, "validate_url", side_effect=AssertionError("offline only")), \
                mock.patch.object(service, "Requester", side_effect=AssertionError("no requester")):
            handler = self._post(imported())
        status, data = handler._send_json.call_args.args
        self.assertEqual(status, 200)
        self.assertEqual(data["preview"]["method"], "GET")
        self.assertNotIn(SECRET, json.dumps(data))
        self.assertNotIn("request_base64", json.dumps(data))
        handler.server.scan_runner.start.assert_not_called()

    def test_invalid_preview_returns_structured_validation_error(self):
        handler = self._post({"request_base64": "!!!"})
        status, data = handler._send_json.call_args.args
        self.assertEqual(status, 400)
        self.assertIn("error", data)
        self.assertIn("code", data)

    def test_preview_rejects_missing_source_url(self):
        handler = self._post({})
        status, data = handler._send_json.call_args.args
        self.assertEqual(status, 400)
        self.assertIn("code", data)

    def test_preview_keeps_api_byte_cap(self):
        handler = server.ScannerRequestHandler.__new__(server.ScannerRequestHandler)
        handler.headers = {"Content-Length": str(server.MAX_POST_BYTES + 1)}
        handler.rfile = mock.Mock()
        with self.assertRaises(service.ScanValidationError):
            handler._read_json_body()
        handler.rfile.read.assert_not_called()


class TestPreviewHttpEnvelope(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.httpd = server.create_server(host="127.0.0.1", port=0, output_dir=self.temp.name,
                                          project_root=self.temp.name)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)
        self.temp.cleanup()

    def post(self, payload, path="/api/request/preview", *, ensure_ascii=False):
        connection = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=2)
        try:
            data = json.dumps(payload, ensure_ascii=ensure_ascii).encode("utf-8")
            connection.request("POST", path, data, {"Content-Type": "application/json"})
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def test_http_preview_envelope_never_contacts_target(self):
        with mock.patch.object(service.scope, "validate_url", side_effect=AssertionError("no target resolution")), \
                mock.patch.object(self.httpd.scan_runner, "start") as start:
            status, data = self.post(imported())
        self.assertEqual(status, 200)
        self.assertEqual(data["preview"]["points"], ["query:id", "query:token", "path:0"])
        self.assertNotIn(SECRET, json.dumps(data))
        start.assert_not_called()

    def test_http_preview_cap_counts_utf8_envelope_bytes(self):
        # Python character length is below the cap; encoded JSON is above it.
        payload = imported(comment="ắ" * 22000)
        self.assertLess(len(json.dumps(payload, ensure_ascii=False)), server.MAX_POST_BYTES)
        status, data = self.post(payload)
        self.assertEqual(status, 400)
        self.assertIn("code", data)
        self.assertNotIn(SECRET, json.dumps(data))


    def assert_validation_400_before_target(self, payload, *, ensure_ascii=False):
        for path in ("/api/request/preview", "/api/scan"):
            with self.subTest(path=path), \
                    mock.patch.object(service.scope, "validate_url") as scope_check, \
                    mock.patch.object(self.httpd.scan_runner, "_run_worker") as worker, \
                    mock.patch.object(service, "Requester") as requester:
                status, data = self.post({**payload, "params": ["id"]}, path,
                                         ensure_ascii=ensure_ascii)
                self.assertEqual(status, 400)
                self.assertIsInstance(data.get("error"), str)
                self.assertIsInstance(data.get("code"), str)
                scope_check.assert_not_called()
                worker.assert_not_called()
                requester.assert_not_called()

    def test_deep_json_600_returns_validation_before_copy_or_target(self):
        nested = {"id": "1"}
        for _ in range(600):
            nested = {"child": nested}
        self.assert_validation_400_before_target({
            "url": "http://192.168.1.50/", "method": "POST", "json_data": nested,
        })

    def test_multipart_lone_surrogate_returns_validation_before_target(self):
        self.assert_validation_400_before_target({
            "url": "http://192.168.1.50/", "method": "POST",
            "content_type": "multipart", "data": {"id": "\ud800"},
        }, ensure_ascii=True)

    def test_invalid_bracket_url_returns_validation_before_target(self):
        self.assert_validation_400_before_target({"url": "http://["})


class TestCliRequestIntake(unittest.TestCase):
    def test_verbose_logging_suppresses_wire_debug_urls(self):
        logger = logging.getLogger("urllib3")
        old_level = logger.level
        try:
            logger.setLevel(logging.NOTSET)
            with mock.patch.object(cli.config.LOG_DIR.__class__, "mkdir"), \
                    mock.patch.object(cli.logging, "FileHandler"), \
                    mock.patch.object(cli.logging, "basicConfig"):
                cli._setup_logging(True)
            self.assertEqual(logger.level, logging.WARNING)
        finally:
            logger.setLevel(old_level)

    def test_preview_needs_no_params_scope_or_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.http"
            path.write_bytes(RAW)
            output = io.StringIO()
            with mock.patch.object(cli, "_setup_logging"), \
                    mock.patch.object(cli.scope, "validate_url", side_effect=AssertionError("no DNS")), \
                    mock.patch.object(cli, "Requester") as factory, contextlib.redirect_stdout(output):
                code = cli.main(["--request-file", str(path), "--preview-request"])
            self.assertEqual(code, 0)
            factory.assert_not_called()
            self.assertNotIn(SECRET, output.getvalue())
            self.assertIn("preview", json.loads(output.getvalue()))

    def test_explicit_import_cli_method_even_get_is_conflict(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.http"
            path.write_bytes(RAW)
            with mock.patch.object(cli, "_setup_logging"), mock.patch.object(cli, "Requester") as factory:
                code = cli.main(["--request-file", str(path), "--method", "GET", "--params", "id"])
            self.assertEqual(code, 2)
            factory.assert_not_called()

    def test_oversized_request_file_rejected_before_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "oversized.http"
            path.write_bytes(b"x" * (32768 + 1))
            with mock.patch.object(cli, "_setup_logging"), mock.patch.object(cli, "Requester") as factory:
                code = cli.main(["--request-file", str(path), "--preview-request"])
            self.assertEqual(code, 2)
            factory.assert_not_called()

    def test_missing_allowlist_rejected_before_scope(self):
        with mock.patch.object(cli, "_setup_logging"), mock.patch.object(cli.scope, "validate_url") as validate, \
                mock.patch.object(cli, "Requester") as factory:
            code = cli.main(["--url", "http://192.168.1.50/?id=1"])
        self.assertEqual(code, 2)
        validate.assert_not_called()
        factory.assert_not_called()

    def test_dry_run_closes_requester_session(self):
        with mock.patch.object(cli, "_setup_logging"), mock.patch.object(cli.scope, "validate_url"), \
                mock.patch.object(cli, "Requester") as factory, \
                mock.patch.object(cli.baseline_mod, "collect", return_value=baseline()), \
                contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(["--url", "http://192.168.1.50/?id=1", "--params", "id", "--dry-run"])
        self.assertEqual(code, 0)
        factory.return_value.session.close.assert_called_once()

    def test_baseline_failure_closes_requester_and_scrubs_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.http"
            path.write_bytes(RAW)
            with mock.patch.object(cli, "_setup_logging"), mock.patch.object(cli.scope, "validate_url"), \
                    mock.patch.object(cli, "Requester") as factory, \
                    mock.patch.object(cli.baseline_mod, "collect", side_effect=RuntimeError(SECRET)), \
                    self.assertLogs("main", level="ERROR") as logs:
                code = cli.main(["--request-file", str(path), "--params", "id"])
            self.assertEqual(code, 3)
            factory.return_value.session.close.assert_called_once()
            self.assertNotIn(SECRET, " ".join(logs.output))


class TestImportedRequestGuards(unittest.TestCase):
    def test_import_uses_existing_budget_and_closes_worker_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = service.ScanRunner(output_dir=tmp)
            with mock.patch.object(service.scope, "validate_url"), \
                    mock.patch("requests.Session") as sessions:
                response = SimpleNamespace(text="OK", status_code=200, headers={})
                sessions.return_value.get.return_value = response
                runner.start(imported(params=["id"], max_requests=1, delay=0))
                runner._thread.join(timeout=2)
                status = runner.get_status()
            self.assertEqual(status["requests_sent"], 1)
            self.assertEqual(sessions.return_value.get.call_count, 1)
            sessions.return_value.close.assert_called_once()
            self.assertNotIn(SECRET, json.dumps(status))

    def test_cancelled_import_prevents_transport_send_and_closes_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = service.ScanRunner(output_dir=tmp)
            with mock.patch.object(service.scope, "validate_url"), \
                    mock.patch.object(service.threading, "Thread"):
                runner.start(imported(params=["id"]))
            template = service._build_scan_options(imported())["template"]
            runner.cancel()
            with mock.patch.object(service.scope, "validate_url"), \
                    mock.patch("requests.Session") as sessions:
                runner._run_worker(runner._job.job_id, template.url, ["id"], "dry_run",
                                   None, None, 10, 0, 1, template, ["1"])
            self.assertEqual(runner.get_status()["state"], "cancelled")
            sessions.return_value.get.assert_not_called()
            sessions.return_value.close.assert_called_once()

    def test_imported_post_is_not_retried(self):
        import requests
        body = b"id=1"
        raw = (b"POST http://192.168.1.50/app/ HTTP/1.1\r\nHost: 192.168.1.50\r\n"
               b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 4\r\n\r\n" + body)
        template = service._build_scan_options({
            "request_base64": base64.b64encode(raw).decode("ascii"),
        })["template"]
        requester = Requester(delay=0, budget=10)
        try:
            with mock.patch.object(service.scope, "validate_url"), \
                    mock.patch.object(requester.session, "request", side_effect=requests.Timeout("synthetic timeout")) as send:
                response = service.send_built(requester, template.build())
            self.assertIsNotNone(response.error)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(requester.stats.sent, 1)
        finally:
            requester.session.close()


class TestReportImportScrubbing(unittest.TestCase):
    def test_both_formats_use_scrubbed_serializations(self):
        obs = CheckObservation(
            "case", "id", "error", "2026-01-01", HttpResponse(
                f"http://user:{SECRET}@192.168.1.50/?token={SECRET}&id=1", 200,
                {"Authorization": SECRET}, f"raw body {SECRET}", 10, 0.1,
                redirect_location=f"http://192.168.1.50/?token={SECRET}", error=SECRET,
            ), SECRET, evidence={"response_excerpt": SECRET, "nested": [SECRET]},
        )
        summary = DetectionSummary("id", "potential", [SECRET], [obs], {"note": SECRET})
        with tempfile.TemporaryDirectory() as tmp:
            paths = report.write(baseline(), [summary], tmp, sensitive_values=(SECRET,))
            for path in paths:
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(SECRET, text)
                self.assertNotIn("raw body", text)
                self.assertIn("***REDACTED***", text)
        self.assertEqual(summary.confidence_notes, [SECRET])


    def test_schema_named_credential_tokens_preserve_report_structure(self):
        for token in ("parameter", "status", "url", "summaries"):
            with self.subTest(token=token), tempfile.TemporaryDirectory() as tmp:
                headers = {"Authorization": "Bearer " + token}
                secrets = collect_sensitive_values("http://192.168.1.50/?id=1", headers)
                observation = CheckObservation(
                    "case", "id", "error", "2026-01-01", HttpResponse(
                        "http://192.168.1.50/?id=1", 200, headers, "raw body", 8, 0.1,
                    ), "stable", evidence={"response_excerpt": token},
                )
                summary = DetectionSummary("id", "potential", [token], [observation])
                json_path, csv_path = report.write(baseline(), [summary], tmp,
                                                   sensitive_values=secrets)
                data = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertEqual(set(data), {"generated_at", "baseline", "summaries"})
                result = data["summaries"][0]
                self.assertEqual(result["parameter"], "id")
                self.assertEqual(result["status"], "potential")
                self.assertEqual(result["confidence_notes"], ["***REDACTED***"])
                response = result["observations"][0]["response"]
                self.assertEqual(response["url"], "http://192.168.1.50/?id=1")
                with csv_path.open(newline="", encoding="utf-8") as handle:
                    rows = list(csv.DictReader(handle))
                self.assertEqual(rows[0]["parameter"], "id")
                self.assertEqual(rows[0]["status"], "potential")
                self.assertEqual(rows[0]["notes"], "***REDACTED***")


    def test_typed_report_enums_survive_token_collision_but_evidence_is_scrubbed(self):
        tokens = ("likely", "error", "query", "auto", "GET", "2026")
        observation = CheckObservation(
            "case", "id", "error", "2026-01-01T00:00:00+00:00", HttpResponse(
                "http://192.168.1.50/?id=1", 200, {}, "raw body", 8, 0.1,
                error="likely error query auto GET 2026", method="GET",
            ), "stable", evidence={"response_excerpt": "likely error query auto GET 2026",
                                    "location": "query", "context": "auto"},
        )
        summary = DetectionSummary("id", "likely", ["likely error"], [observation])
        with tempfile.TemporaryDirectory() as tmp:
            json_path, csv_path = report.write(baseline(), [summary], tmp, sensitive_values=tokens)
            data = json.loads(json_path.read_text(encoding="utf-8"))
            result = data["summaries"][0]
            obs = result["observations"][0]
            self.assertEqual(result["status"], "likely")
            self.assertEqual((obs["technique"], obs["location"], obs["context"], obs["response"]["method"]),
                             ("error", "query", "auto", "GET"))
            self.assertEqual(obs["timestamp"], observation.timestamp)
            for token in tokens:
                self.assertNotIn(token, obs["evidence"]["response_excerpt"])
                self.assertNotIn(token, obs["response"]["error"])
            with csv_path.open(newline="", encoding="utf-8") as handle:
                row = next(csv.DictReader(handle))
            self.assertEqual((row["status"], row["technique"], row["location"], row["context"], row["method"]),
                             ("likely", "error", "query", "auto", "GET"))
            self.assertNotIn("likely", row["notes"])


if __name__ == "__main__":
    unittest.main()
