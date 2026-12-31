import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from core.models import BaselineResult, CheckObservation, DetectionSummary, HttpResponse
from reports import report


def _baseline() -> BaselineResult:
    return BaselineResult(
        samples=[],
        median_time=0.1,
        mad_time=0.02,
        max_time=0.2,
        median_response_length=100.0,
        status_codes={200},
        similarity_scores=[0.99],
        is_dynamic=False,
        is_stable=True,
        normalized_bodies=["hello"],
    )


class TestReport(unittest.TestCase):
    def test_formula_injection_defused(self) -> None:
        self.assertEqual(report._defuse("=cmd|'calc'!A1"), "'=cmd|'calc'!A1")
        self.assertEqual(report._defuse("+123"), "'+123")
        self.assertEqual(report._defuse("-x"), "'-x")
        self.assertEqual(report._defuse("@user"), "'@user")
        self.assertEqual(report._defuse("hello"), "hello")

    def test_header_redaction(self) -> None:
        redacted = report._redact(
            {"Cookie": "abc=1", "Server": "nginx", "Authorization": "Bearer x"}
        )
        self.assertEqual(redacted["Cookie"], "***REDACTED***")
        self.assertEqual(redacted["Authorization"], "***REDACTED***")
        self.assertEqual(redacted["Server"], "nginx")

    def test_write_creates_files(self) -> None:
        summary = DetectionSummary(parameter="id", status="not_detected",
                                   confidence_notes=["clean"])
        with tempfile.TemporaryDirectory() as tmp:
            j, c = report.write(_baseline(), [summary], Path(tmp))
            self.assertTrue(j.exists())
            self.assertTrue(c.exists())
            data = json.loads(j.read_text(encoding="utf-8"))
            self.assertEqual(data["summaries"][0]["status"], "not_detected")

    def test_body_not_stored_raw(self) -> None:
        from core.models import CheckObservation
        obs = CheckObservation(
            test_id="t",
            parameter="id",
            technique="error",
            timestamp="2024-01-01T00:00:00Z",
            response=HttpResponse(
                url="http://10.0.0.1/x",
                status_code=200,
                headers={"Cookie": "session=abc"},
                body="<html>secret</html>",
                response_length=19,
                response_time=0.1,
            ),
            baseline_reference="",
            evidence={},
        )
        summary = DetectionSummary(parameter="id", status="not_detected",
                                   observations=[obs])
        with tempfile.TemporaryDirectory() as tmp:
            j, _ = report.write(_baseline(), [summary], Path(tmp))
            text = j.read_text(encoding="utf-8")
            self.assertNotIn("<html>secret</html>", text)
            self.assertIn("body_hash", text)
            self.assertIn("***REDACTED***", text)

    def test_collision_safe_filenames_and_location_context_columns(self) -> None:
        from core.models import CheckObservation

        obs = CheckObservation(
            test_id="err_form",
            parameter="form:id",
            technique="error",
            timestamp="2026-12-26T00:00:00+00:00",
            response=HttpResponse(
                url="http://10.0.0.1/x",
                status_code=200,
                headers={},
                body="err",
                response_length=3,
                response_time=0.01,
                method="POST",
            ),
            baseline_reference="stable",
            evidence={"payload": "1'", "location": "form", "context": "single_quote"},
        )
        summary = DetectionSummary(
            parameter="form:id",
            status="not_detected",
            confidence_notes=["clean"],
            observations=[obs],
            evidence_summary={"new_errors": {}},
        )
        fixed = datetime(2026, 12, 26, 12, 0, 0, 123000, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("reports.report.datetime") as dt_cls:
                dt_cls.now.return_value = fixed
                j1, c1 = report.write(_baseline(), [summary], Path(tmp))
                j2, c2 = report.write(_baseline(), [summary], Path(tmp))
            self.assertNotEqual(j1.name, j2.name)
            self.assertNotEqual(c1.name, c2.name)
            self.assertTrue(j1.exists() and j2.exists() and c1.exists() and c2.exists())
            data = json.loads(j1.read_text(encoding="utf-8"))
            obs_json = data["summaries"][0]["observations"][0]
            self.assertEqual(obs_json["location"], "form")
            self.assertEqual(obs_json["context"], "single_quote")
            self.assertEqual(obs_json["response"]["method"], "POST")
            csv_text = c1.read_text(encoding="utf-8")
            header = csv_text.splitlines()[0]
            self.assertIn("method,location,context", header)


if __name__ == "__main__":
    unittest.main()