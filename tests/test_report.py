import json
import tempfile
import unittest
from pathlib import Path

from core.models import BaselineResult, DetectionSummary, HttpResponse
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


if __name__ == "__main__":
    unittest.main()