import unittest

from analyzer import detector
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


def _baseline(bodies: list[str], stable: bool = True) -> BaselineResult:
    return BaselineResult(
        samples=[],
        median_time=0.1,
        mad_time=0.02,
        max_time=0.15,
        median_response_length=float(sum(len(b) for b in bodies)) / max(1, len(bodies)),
        status_codes={200},
        similarity_scores=[0.99],
        is_dynamic=False,
        is_stable=stable,
        normalized_bodies=[detector.normalizer.normalize(b, []) for b in bodies],
    )


def _obs(test_id, technique, body, evidence=None, iteration=1):
    return CheckObservation(
        test_id=test_id,
        parameter="id",
        technique=technique,
        timestamp="2024-01-01T00:00:00Z",
        response=_resp(body),
        baseline_reference="",
        iteration=iteration,
        evidence=evidence or {"payload": ""},
    )


class TestDetector(unittest.TestCase):
    def test_not_tested_when_no_observations(self) -> None:
        s = detector.analyze("id", _baseline(["a"]), [])
        self.assertEqual(s.status, "not_tested")

    def test_inconclusive_when_baseline_unstable(self) -> None:
        s = detector.analyze("id", _baseline(["x"], stable=False), [
            _obs("err_quote_single", "error", "no error here")
        ])
        self.assertEqual(s.status, "inconclusive")

    def test_not_detected_when_all_clean(self) -> None:
        bl = _baseline(["hello world"])
        obs = [
            _obs("err_quote_single", "error", "hello world", {"payload": "1'"}),
        ]
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "not_detected")

    def test_potential_from_single_error(self) -> None:
        bl = _baseline(["clean page"])
        obs = [
            _obs(
                "err_quote_single",
                "error",
                "Warning: mysql_fetch_array(): ...",
                {"payload": "1'"},
            )
        ]
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "potential")

    def test_likely_from_multiple_new_errors(self) -> None:
        bl = _baseline(["clean page"])
        obs = [
            _obs(
                "err_1",
                "error",
                "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
                {"payload": "1'"},
            ),
            _obs("err_2", "error", "MySqlException: syntax error", {"payload": '1"'}),
        ]
        s = detector.analyze("id", bl, obs)
        self.assertEqual(s.status, "likely")
        self.assertIn("You have an error in your SQL syntax", obs[0].evidence.get("response_excerpt", ""))
        self.assertEqual(obs[0].evidence.get("matched_dbms"), "mysql")

    def test_boolean_consistent_gives_likely(self) -> None:
        bl = _baseline(["row: alice"])
        obs = []
        for rnd in (1, 2):
            obs.append(_obs("bool_quoted_true", "boolean", "row: alice",
                            {"payload": "1' AND '1'='1", "branch": "true",
                             "round": rnd, "case": "bool_quoted"}))
            obs.append(_obs("bool_quoted_false", "boolean", "",
                            {"payload": "1' AND '1'='2", "branch": "false",
                             "round": rnd, "case": "bool_quoted"}))
        s = detector.analyze("id", bl, obs)
        self.assertIn(s.status, ("potential", "likely"))
        self.assertIsNotNone(s.evidence_summary.get("boolean"))