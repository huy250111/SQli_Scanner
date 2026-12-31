"""Offline unit tests for Component B: intake csrf_rotate, report meta/batch, diff, batch runner, and CLI flags."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import config
import main as cli
from core import batch as batch_mod
from core.intake import build_template
from core.models import BaselineResult, CheckObservation, DetectionSummary, HttpResponse
from core.target import TargetError
from reports import diff as diff_mod
from reports import report as report_mod


def _baseline(median_time: float = 0.1, is_stable: bool = True) -> BaselineResult:
    return BaselineResult(
        samples=[],
        median_time=median_time,
        mad_time=0.01,
        max_time=median_time + 0.05,
        median_response_length=120.0,
        status_codes={200},
        similarity_scores=[0.99],
        is_dynamic=False,
        is_stable=is_stable,
        normalized_bodies=["ok"],
    )


def _fake_obs(parameter: str = "id", technique: str = "error") -> CheckObservation:
    return CheckObservation(
        test_id=f"{technique}_1",
        parameter=parameter,
        technique=technique,
        timestamp="2026-12-31T00:00:00+00:00",
        response=HttpResponse(
            url="http://10.0.0.5/app?id=1",
            status_code=200,
            headers={},
            body="ok",
            response_length=2,
            response_time=0.05,
            method="GET",
        ),
        baseline_reference="stable",
        evidence={"location": "query", "context": "auto"},
    )


class TestIntakeCsrfRotate(unittest.TestCase):
    def test_manual_default_and_true_csrf_rotate(self) -> None:
        t_default = build_template({"url": "http://10.0.0.1/form", "method": "POST"})
        self.assertFalse(getattr(t_default, "csrf_rotate", False))

        t_true = build_template({
            "url": "http://10.0.0.1/form",
            "method": "POST",
            "csrf_field": "user_token",
            "csrf_rotate": True,
        })
        self.assertTrue(getattr(t_true, "csrf_rotate", False))

    def test_imported_request_csrf_rotate(self) -> None:
        raw = (
            b"POST /csrf HTTP/1.1\r\n"
            b"Host: 10.0.0.1\r\n"
            b"Content-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: 4\r\n\r\n"
            b"id=1"
        )
        t = build_template({
            "request_base64": base64.b64encode(raw).decode("ascii"),
            "request_scheme": "http",
            "csrf_field": "user_token",
            "csrf_rotate": True,
        })
        self.assertTrue(getattr(t, "csrf_rotate", False))

    def test_non_bool_csrf_rotate_rejected(self) -> None:
        with self.assertRaises(TargetError):
            build_template({"url": "http://10.0.0.1/form", "csrf_rotate": "yes"})


class TestReportMetaAndBatchWrite(unittest.TestCase):
    def test_write_with_scan_meta_scrubs_secrets_and_restores_enums(self) -> None:
        secret = "GET"  # collides with HTTP method enum!
        token = "super-secret-token-99"
        summary = DetectionSummary(
            parameter="id",
            status="likely",
            confidence_notes=["detected"],
            observations=[_fake_obs("id", "error")],
            evidence_summary={"new_errors": {"mysql": ["err_1"]}},
        )
        scan_meta = {
            "target_url": f"http://10.0.0.1/search?id=1&api_key={token}",
            "method": "GET",
            "content_type": "form",
            "dbms": "mysql",
            "context": "single_quote",
            "requests_sent": 42,
            "request_budget": 100,
            "budget_hit": False,
            "completed_phases": ["baseline", "error", "probe", "invalid_phase"],
            "waf_suspected": True,
            "batch_id": "batch01abc",
        }
        with tempfile.TemporaryDirectory() as tmp:
            json_path, csv_path = report_mod.write(
                _baseline(),
                [summary],
                Path(tmp),
                sensitive_values=(secret, token),
                scan_meta=scan_meta,
            )
            self.assertTrue(json_path.exists() and csv_path.exists())
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertIn("meta", data)
            meta = data["meta"]
            self.assertNotIn(token, meta["target_url"])
            self.assertEqual(meta["method"], "GET")
            self.assertEqual(meta["content_type"], "form")
            self.assertEqual(meta["dbms"], "mysql")
            self.assertEqual(meta["context"], "single_quote")
            self.assertEqual(meta["requests_sent"], 42)
            self.assertEqual(meta["request_budget"], 100)
            self.assertFalse(meta["budget_hit"])
            self.assertEqual(meta["completed_phases"], ["baseline", "error", "probe"])
            self.assertTrue(meta["waf_suspected"])
            self.assertEqual(meta["batch_id"], "batch01abc")
            self.assertEqual(data["summaries"][0]["status"], "likely")

    def test_write_without_scan_meta_backward_compatible(self) -> None:
        summary = DetectionSummary(parameter="id", status="not_detected")
        with tempfile.TemporaryDirectory() as tmp:
            json_path, _ = report_mod.write(_baseline(), [summary], Path(tmp))
            data = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertNotIn("meta", data)
            self.assertEqual(data["summaries"][0]["status"], "not_detected")

    def test_write_batch_creates_timestamped_file_and_scrubs(self) -> None:
        secret = "batch-secret-xyz"
        payload = {
            "batch_id": "abc1234567",
            "state": "completed",
            "total_targets": 1,
            "targets": [
                {
                    "index": 1,
                    "label": f"http://10.0.0.1/?token={secret}",
                    "status": "completed",
                    "overall_status": "likely",
                    "method": "GET",
                    "report_json": "scan_20261231_000000_000.json",
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = report_mod.write_batch(payload, Path(tmp), sensitive_values=(secret,))
            self.assertTrue(path.name.startswith("batch_"))
            self.assertTrue(path.name.endswith(".json"))
            raw = path.read_text(encoding="utf-8")
            self.assertNotIn(secret, raw)
            loaded = json.loads(raw)
            self.assertEqual(loaded["batch_id"], "abc1234567")
            self.assertEqual(loaded["state"], "completed")
            self.assertEqual(loaded["targets"][0]["overall_status"], "likely")


class TestReportDiff(unittest.TestCase):
    def test_compare_reports_all_transitions_and_legacy_without_meta(self) -> None:
        base_report = {
            "generated_at": "2026-12-30T10:00:00+00:00",
            "baseline": {"median_time": 0.10, "is_stable": True},
            "summaries": [
                {"parameter": "a", "status": "not_detected", "evidence_summary": {}},
                {"parameter": "b", "status": "likely", "evidence_summary": {"new_errors": {"mysql": ["e1", "e2"]}}},
                {"parameter": "c", "status": "potential", "evidence_summary": {"timing": {"differential_detected": True}}},
                {"parameter": "old_only", "status": "inconclusive", "evidence_summary": {}},
            ],
        }
        target_report = {
            "generated_at": "2026-12-31T10:00:00+00:00",
            "meta": {"target_url": "http://10.0.0.1/", "method": "GET"},
            "baseline": {"median_time": 0.25, "is_stable": True},
            "summaries": [
                {"parameter": "a", "status": "likely", "evidence_summary": {"new_errors": {"sqlite": ["e1", "e2"]}}},
                {"parameter": "b", "status": "not_detected", "evidence_summary": {}},
                {"parameter": "c", "status": "potential", "evidence_summary": {"probe": {"error_count": 2}}},
                {"parameter": "new_only", "status": "potential", "evidence_summary": {"union": {"count": 1}}},
            ],
        }
        diff = diff_mod.compare_reports(base_report, target_report)
        self.assertEqual(diff["base_generated_at"], "2026-12-30T10:00:00+00:00")
        self.assertEqual(diff["target_generated_at"], "2026-12-31T10:00:00+00:00")
        self.assertAlmostEqual(diff["baseline_delta"]["median_time_delta"], 0.15)
        self.assertTrue(diff["baseline_delta"]["base_stable"])
        self.assertTrue(diff["baseline_delta"]["target_stable"])
        self.assertEqual(
            diff["summary_counts"],
            {"regressed": 1, "resolved": 1, "unchanged": 1, "added": 1, "removed": 1},
        )
        by_param = {p["parameter"]: p for p in diff["parameters"]}
        self.assertEqual(by_param["a"]["change"], "regressed")
        self.assertEqual(by_param["a"]["target_signals"]["error"], 2)
        self.assertEqual(by_param["b"]["change"], "resolved")
        self.assertEqual(by_param["b"]["base_signals"]["error"], 2)
        self.assertEqual(by_param["c"]["change"], "unchanged")
        self.assertEqual(by_param["c"]["target_signals"]["probe"], 2)
        self.assertEqual(by_param["old_only"]["change"], "removed")
        self.assertIsNone(by_param["old_only"]["target_status"])
        self.assertEqual(by_param["new_only"]["change"], "added")
        self.assertIsNone(by_param["new_only"]["base_status"])

    def test_compare_reports_rejects_non_dict(self) -> None:
        with self.assertRaises(ValueError):
            diff_mod.compare_reports([], {})  # type: ignore[arg-type]


class TestBatchLoaderAndRunner(unittest.TestCase):
    def test_load_batch_file_json_list_object_and_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # JSON object with "targets"
            p_obj = tmp_dir / "manifest_obj.json"
            p_obj.write_text(
                json.dumps({"targets": [{"url": "http://10.0.0.1/?id=1", "params": ["id"]}]}),
                encoding="utf-8",
            )
            specs_obj = batch_mod.load_batch_file(p_obj)
            self.assertEqual(len(specs_obj), 1)
            self.assertEqual(specs_obj[0].url, "http://10.0.0.1/?id=1")

            # JSON list
            p_list = tmp_dir / "manifest_list.json"
            p_list.write_text(
                json.dumps([{"url": "http://10.0.0.2/?q=1", "params": "q"}]),
                encoding="utf-8",
            )
            specs_list = batch_mod.load_batch_file(p_list)
            self.assertEqual(len(specs_list), 1)
            self.assertEqual(specs_list[0].params, "q")

            # Text URL|params
            p_txt = tmp_dir / "targets.txt"
            p_txt.write_text(
                "# comment\n\nhttp://10.0.0.1/a?id=1|id\nhttp://10.0.0.2/b?x=1|query:x\n",
                encoding="utf-8",
            )
            specs_txt = batch_mod.load_batch_file(p_txt)
            self.assertEqual(len(specs_txt), 2)
            self.assertEqual(specs_txt[1].params, "query:x")

    def test_batch_enforces_max_targets_and_total_budget_cap(self) -> None:
        max_targets = getattr(config, "MAX_BATCH_TARGETS", 20)
        too_many = [{"url": f"http://10.0.0.1/?id={i}", "params": "id"} for i in range(max_targets + 1)]
        with self.assertRaises(batch_mod.BatchError):
            batch_mod.run_batch(too_many)

        max_budget = getattr(config, "MAX_BATCH_TOTAL_REQUESTS", 2000)
        with self.assertRaises(batch_mod.BatchError):
            batch_mod.run_batch(
                [{"url": "http://10.0.0.1/?id=1", "params": "id"}],
                max_total_requests=max_budget + 1,
            )

    def test_run_batch_isolates_bad_scope_and_writes_reports(self) -> None:
        progress_events: list[dict] = []

        def fake_baseline_collect(url, requester, **kwargs):
            requester.stats.sent += 3
            return _baseline()

        def fake_check_run(url, parameter, allowlist, baseline, requester, **kwargs):
            requester.stats.sent += 1
            return [_fake_obs(parameter, "error")]

        targets = [
            {"url": "http://10.0.0.1/ok?id=1", "params": "id", "label": "ok-target"},
            {"url": "http://8.8.8.8/out-of-scope?id=1", "params": "id", "label": "bad-scope"},
            {"url": "http://10.0.0.2/ok2?id=1", "params": "id", "label": "ok-target-2"},
        ]

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(batch_mod.baseline_mod, "collect", side_effect=fake_baseline_collect), \
                    mock.patch.object(batch_mod.error_check, "run", side_effect=fake_check_run), \
                    mock.patch.object(batch_mod.probe_check, "run", return_value=[]), \
                    mock.patch.object(batch_mod.boolean_check, "run", return_value=[]), \
                    mock.patch.object(batch_mod.union_check, "run", return_value=[]), \
                    mock.patch.object(batch_mod.timing_check, "run", return_value=[]):
                result = batch_mod.run_batch(
                    targets,
                    output_dir=Path(tmp),
                    max_total_requests=100,
                    on_progress=progress_events.append,
                )

            self.assertEqual(result["state"], "completed")
            self.assertEqual(result["total_targets"], 3)
            self.assertEqual(result["completed_targets"], 2)
            self.assertEqual(result["rejected_targets"], 1)
            self.assertEqual(len(progress_events), 3)
            self.assertEqual(result["targets"][0]["status"], "completed")
            self.assertEqual(result["targets"][1]["status"], "rejected")
            self.assertEqual(result["targets"][2]["status"], "completed")

            # Verify child report has meta + batch_id and batch report exists
            child_path = Path(tmp) / result["targets"][0]["report_json"]
            self.assertTrue(child_path.exists())
            child_data = json.loads(child_path.read_text(encoding="utf-8"))
            self.assertEqual(child_data["meta"]["batch_id"], result["batch_id"])
            batch_path = Path(result["batch_report_path"])
            self.assertTrue(batch_path.exists())

    def test_run_batch_respects_cancel_event(self) -> None:
        cancel = threading.Event()
        cancel.set()
        with tempfile.TemporaryDirectory() as tmp:
            result = batch_mod.run_batch(
                [{"url": "http://10.0.0.1/ok?id=1", "params": "id"}],
                output_dir=Path(tmp),
                cancel_event=cancel,
            )
            self.assertEqual(result["state"], "cancelled")
            self.assertEqual(result["targets"][0]["status"], "cancelled")


class TestCliFlags(unittest.TestCase):
    def test_cli_diff_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "r1.json"
            p2 = Path(tmp) / "r2.json"
            p1.write_text(
                json.dumps({
                    "generated_at": "2026-12-30T00:00:00+00:00",
                    "baseline": {"median_time": 0.1, "is_stable": True},
                    "summaries": [{"parameter": "id", "status": "not_detected", "evidence_summary": {}}],
                }),
                encoding="utf-8",
            )
            p2.write_text(
                json.dumps({
                    "generated_at": "2026-12-31T00:00:00+00:00",
                    "baseline": {"median_time": 0.2, "is_stable": True},
                    "summaries": [{"parameter": "id", "status": "likely", "evidence_summary": {"new_errors": {"mysql": ["e1", "e2"]}}}],
                }),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["--diff", str(p1), str(p2)])
            self.assertEqual(rc, 0)
            out = buf.getvalue()
            self.assertIn("regressed=1", out)
            self.assertIn("id", out)

    def test_cli_csrf_rotate_and_batch_flags_parse(self) -> None:
        args = cli._parse_args([
            "--url", "http://10.0.0.1/csrf",
            "--method", "POST",
            "--data", "id=1",
            "--csrf-field", "user_token",
            "--csrf-rotate",
            "--params", "form:id",
        ])
        self.assertTrue(args.csrf_rotate)
        template = cli._build_template(args)
        self.assertTrue(getattr(template, "csrf_rotate", False))

        batch_args = cli._parse_args(["--batch-file", "manifest.json", "--batch-max-requests", "500"])
        self.assertEqual(batch_args.batch_file, "manifest.json")
        self.assertEqual(batch_args.batch_max_requests, 500)


if __name__ == "__main__":
    unittest.main()
