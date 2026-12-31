"""Regressions for Boolean timeout, Union baseline canary, and partial budget."""

from __future__ import annotations

import unittest
from unittest import mock

from analyzer import detector
from checks import error_check
from core.models import BaselineResult, CheckObservation, HttpResponse
from core.requester import BudgetExhausted, Requester


def _baseline(body: str = "clean page") -> BaselineResult:
    sample = HttpResponse("http://10.0.0.1/?id=1", 200, {}, body, len(body), 0.05)
    return BaselineResult(
        samples=[sample], median_time=0.05, mad_time=0.01, max_time=0.06,
        median_response_length=float(len(body)), status_codes={200},
        similarity_scores=[1.0], is_dynamic=False, is_stable=True,
        normalized_bodies=[detector.normalizer.normalize(body, [])],
    )


class TestReliabilityFixes(unittest.TestCase):
    def test_boolean_timeout_does_not_promote_to_likely(self) -> None:
        bl = _baseline("row: alice")
        obs = []
        for rnd in (1, 2):
            ok_resp = HttpResponse("http://10.0.0.1/?id=1", 200, {}, "row: alice", 10, 0.05)
            err_resp = HttpResponse("http://10.0.0.1/?id=1", None, {}, "", 0, 10.0, error="timed out")
            obs.append(CheckObservation("bool_t", "id", "boolean", "2026-01-01T00:00:00Z", ok_resp, "", rnd,
                                        {"payload": "1' AND '1'='1", "branch": "true", "round": rnd, "case": "c1"}))
            obs.append(CheckObservation("bool_f", "id", "boolean", "2026-01-01T00:00:00Z", err_resp, "", rnd,
                                        {"payload": "1' AND '1'='2", "branch": "false", "round": rnd, "case": "c1"}))
        summary = detector.analyze("id", bl, obs)
        self.assertEqual(summary.status, "not_detected")

    def test_union_canary_present_in_baseline_is_ignored(self) -> None:
        canary = "ztrongz_canary_9f2a"
        bl = _baseline(f"page already has {canary}")
        resp = HttpResponse("http://10.0.0.1/?id=1", 200, {}, f"page already has {canary}", 36, 0.05)
        obs = [CheckObservation("union_1", "id", "union", "2026-01-01T00:00:00Z", resp, "", 1,
                                {"payload": "1' UNION SELECT 'ztrongz_canary_9f2a'-- -", "canary": canary})]
        summary = detector.analyze("id", bl, obs)
        self.assertEqual(summary.status, "not_detected")

    def test_budget_exhausted_mid_check_attaches_partial_observations(self) -> None:
        bl = _baseline("ok")
        req = Requester(delay=0.0, timeout=1.0, budget=2)
        self.addCleanup(req.session.close)
        fake = mock.Mock(status_code=200, text="ok", headers={})
        with mock.patch("core.requester.scope.validate_url"), \
             mock.patch.object(req.session, "get", return_value=fake):
            with self.assertRaises(BudgetExhausted) as ctx:
                error_check.run("http://10.0.0.1/?id=1", "id", ["id"], bl, req)
        self.assertEqual(len(ctx.exception.partial), 2)


if __name__ == "__main__":
    unittest.main()
