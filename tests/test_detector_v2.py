"""Tests for V2 detection signals: DBMS patterns, reflection, boolean, timing."""

from __future__ import annotations

import unittest

from analyzer import detector
from checks import cases
from core.models import BaselineResult, CheckObservation, HttpResponse


def _resp(body: str, status: int = 200, t: float = 0.1) -> HttpResponse:
    return HttpResponse(
        url="http://10.0.0.1/x",
        status_code=status,
        headers={},
        body=body,
        response_length=len(body),
        response_time=t,
    )


def _baseline(
    bodies: list[str],
    statuses: set[int] | None = None,
    median_time: float = 0.1,
) -> BaselineResult:
    return BaselineResult(
        samples=[],
        median_time=median_time,
        mad_time=0.02,
        max_time=median_time + 0.05,
        median_response_length=float(sum(len(b) for b in bodies)) / max(1, len(bodies)),
        status_codes=statuses or {200},
        similarity_scores=[0.99],
        is_dynamic=False,
        is_stable=True,
        normalized_bodies=[detector.normalizer.normalize(b, []) for b in bodies],
    )


def _obs(test_id, technique, body, evidence=None, iteration=1, status=200, t=0.1):
    return CheckObservation(
        test_id=test_id,
        parameter="id",
        technique=technique,
        timestamp="2024-01-01T00:00:00Z",
        response=_resp(body, status=status, t=t),
        baseline_reference="",
        iteration=iteration,
        evidence=evidence or {"payload": ""},
    )


class TestDbmsPatterns(unittest.TestCase):
    def test_new_dbms_error_patterns_covered(self) -> None:
        bodies = [
            'sqlite3.OperationalError: near "foo": syntax error',
            'ERROR: syntax error at or near "1"',
            "System.Data.SqlClient.SqlException: Incorrect syntax near '1'",
            "ORA-00933: SQL command not properly ended",
            "ORA-01756: quoted string not properly terminated",
            "PDOException: SQLSTATE[42000]: Syntax error or access violation",
        ]
        found = detector._detect_dbms([b.lower() for b in bodies])
        self.assertIn("sqlite", found)
        self.assertIn("postgresql", found)
        self.assertIn("mssql", found)
        self.assertIn("oracle", found)

    def test_pdoexception_pattern(self) -> None:
        bl = _baseline(["clean page"])
        obs = [
            _obs(
                "err_pdo",
                "error",
                "Fatal error: Uncaught PDOException: SQLSTATE[42000]: Syntax error",
                {"payload": "1'"},
            )
        ]
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "potential")
        self.assertIn("mysql", s.evidence_summary["new_errors"])


class TestFindNewErrors(unittest.TestCase):
    def test_reflected_payload_does_not_count_as_sql_error(self) -> None:
        bl = _baseline(["clean page"])
        echoed = "You have an error in your SQL syntax"
        obs = [
            _obs(
                "err_quote_single",
                "error",
                f"<html>Search: {echoed}</html>",
                {"payload": echoed},
            )
        ]
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "not_detected")
        self.assertEqual(s.evidence_summary.get("new_errors", {}), {})

    def test_multiple_new_errors_same_dbms_is_likely(self) -> None:
        bl = _baseline(["clean page"])
        obs = [
            _obs("err_1", "error", "sqlite3.OperationalError: near \"x\": syntax error", {"payload": "1'"}),
            _obs("err_2", "error", "sqlite3.OperationalError: near \"y\": syntax error", {"payload": "1)"}),
        ]
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "likely")
        self.assertIn("sqlite", s.evidence_summary["new_errors"])


class TestBooleanV2(unittest.TestCase):
    def test_best_case_ratio_not_diluted_by_other_contexts(self) -> None:
        bl = _baseline(["row: alice"])
        obs = []
        for rnd in (1, 2):
            obs.append(
                _obs(
                    "bool_quoted_true",
                    "boolean",
                    "row: alice",
                    {"payload": "1' AND '1'='1", "branch": "true", "round": rnd, "case": "bool_quoted"},
                )
            )
            obs.append(
                _obs(
                    "bool_quoted_false",
                    "boolean",
                    "",
                    {"payload": "1' AND '1'='2", "branch": "false", "round": rnd, "case": "bool_quoted"},
                )
            )
            obs.append(
                _obs(
                    "bool_numeric_true",
                    "boolean",
                    "row: alice",
                    {"payload": "1 AND 1=1", "branch": "true", "round": rnd, "case": "bool_numeric"},
                )
            )
            obs.append(
                _obs(
                    "bool_numeric_false",
                    "boolean",
                    "row: alice",
                    {"payload": "1 AND 1=2", "branch": "false", "round": rnd, "case": "bool_numeric"},
                )
            )
        s = detector.analyze("id", bl, obs)
        boolean = s.evidence_summary["boolean"]
        self.assertEqual(boolean["best_case"], "bool_quoted")
        self.assertEqual(boolean["ratio"], 1.0)
        self.assertEqual(boolean["best_case_rounds"], 2)
        self.assertEqual(s.status, "likely")
        self.assertIn("bool_quoted", " ".join(s.confidence_notes))

    def test_status_difference_signal(self) -> None:
        bl = _baseline(["Name: Alice | Role: Admin"])
        obs = []
        for rnd in (1, 2):
            obs.append(
                _obs(
                    "bool_status_true",
                    "boolean",
                    "Name: Alice | Role: Admin",
                    {"payload": "1' AND '1'='1", "branch": "true", "round": rnd, "case": "bool_s"},
                    status=200,
                )
            )
            obs.append(
                _obs(
                    "bool_status_false",
                    "boolean",
                    "Not Found",
                    {"payload": "1' AND '1'='2", "branch": "false", "round": rnd, "case": "bool_s"},
                    status=404,
                )
            )
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "likely")
        self.assertIn("status", obs[0].evidence.get("signal_basis", []))

    def test_text_content_length_signal(self) -> None:
        base_body = "Q" * 600 + " row exists"
        long_false = base_body + "x" * 100
        bl = _baseline([base_body])
        obs = []
        for rnd in (1, 2):
            obs.append(
                _obs(
                    "bool_text_true",
                    "boolean",
                    base_body,
                    {"payload": "1' AND '1'='1", "branch": "true", "round": rnd, "case": "bool_t"},
                )
            )
            obs.append(
                _obs(
                    "bool_text_false",
                    "boolean",
                    long_false,
                    {"payload": "1' AND '1'='2", "branch": "false", "round": rnd, "case": "bool_t"},
                )
            )
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "likely")
        self.assertEqual(obs[0].evidence.get("signal_basis"), ["text_content_length"])

    def test_single_round_case_not_promoted_to_likely(self) -> None:
        bl = _baseline(["row: alice"])
        obs = [
            _obs(
                "bool_quoted_true",
                "boolean",
                "row: alice",
                {"payload": "1' AND '1'='1", "branch": "true", "round": 1, "case": "bool_quoted"},
            ),
            _obs(
                "bool_quoted_false",
                "boolean",
                "",
                {"payload": "1' AND '1'='2", "branch": "false", "round": 1, "case": "bool_quoted"},
            ),
            _obs(
                "bool_numeric_true",
                "boolean",
                "row: alice",
                {"payload": "1 AND 1=1", "branch": "true", "round": 1, "case": "bool_numeric"},
            ),
            _obs(
                "bool_numeric_false",
                "boolean",
                "",
                {"payload": "1 AND 1=2", "branch": "false", "round": 1, "case": "bool_numeric"},
            ),
        ]
        s = detector.analyze("id", bl, obs)
        self.assertNotEqual(s.status, "likely")


class TestTimingV2(unittest.TestCase):
    def test_differential_gap_is_detected_but_stays_potential(self) -> None:
        bl = _baseline(["clean page"], median_time=0.1)
        obs = []
        for _ in range(3):
            obs.append(
                _obs(
                    "timing_sleep_1",
                    "timing",
                    "clean page",
                    {
                        "payload": "1' AND SLEEP(1)-- -",
                        "sleep_seconds": 1,
                        "engine": "mysql",
                        "context": "auto",
                    },
                    t=1.05,
                )
            )
            obs.append(
                _obs(
                    "timing_sleep_3",
                    "timing",
                    "clean page",
                    {
                        "payload": "1' AND SLEEP(3)-- -",
                        "sleep_seconds": 3,
                        "engine": "mysql",
                        "context": "auto",
                    },
                    t=3.05,
                )
            )
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "potential")
        timing = s.evidence_summary["timing"]
        self.assertTrue(timing["differential_detected"])
        self.assertGreaterEqual(timing["differential"]["mysql"]["gap"], 1.0)
        self.assertNotIn("likely", s.status)


class TestCasesV2(unittest.TestCase):
    def test_context_specific_cases_are_filtered(self) -> None:
        self.assertEqual({c.context for c in cases.error_cases("auto", "numeric")}, {"numeric"})
        self.assertEqual({c.context for c in cases.boolean_cases("auto", "paren")}, {"paren"})
        self.assertTrue(all(c.context == "double_quote" for c in cases.error_cases("auto", "double_quote")))

    def test_union_case_variants(self) -> None:
        single = cases.union_cases(2, "mysql", "single_quote")
        self.assertTrue(all("FROM dual" not in c.payload_template for c in single))
        oracle = cases.union_cases(2, "oracle", "single_quote")
        self.assertTrue(all("FROM dual" in c.payload_template for c in oracle))
        numeric = cases.union_cases(2, "auto", "numeric")
        self.assertTrue(all(c.payload_template.startswith("1 UNION SELECT") for c in numeric))

    def test_timing_payloads_per_engine_and_context(self) -> None:
        pg = cases.timing_cases("postgresql", "double_quote")
        self.assertTrue(any("pg_sleep(1)" in c.input_value for c in pg))
        self.assertTrue(all(c.input_value.startswith('1" AND ') for c in pg))

        mssql = cases.timing_cases("mssql", "numeric")
        self.assertTrue(any("WAITFOR DELAY '0:0:1'" in c.input_value for c in mssql))
        self.assertTrue(all(c.input_value.startswith("1;") for c in mssql))

        ora = cases.timing_cases("oracle", "single_quote")
        self.assertTrue(any("DBMS_PIPE.RECEIVE_MESSAGE" in c.input_value for c in ora))


if __name__ == "__main__":
    unittest.main()
