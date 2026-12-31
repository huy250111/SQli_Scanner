"""Kiểm thử Giai đoạn 1: ngữ cảnh mới, payload tùy chỉnh, probe và WAF."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import config
from analyzer import detector
from checks import cases, custom_check, probe_check
from core import payloads
from core.models import BaselineResult, CheckObservation, HttpResponse
from web import service


class FakeRequester:
    def __init__(self, status_code: int = 200, body: str = "ok") -> None:
        self.status_code = status_code
        self.body = body
        self.calls: list[tuple] = []

    def _response(self, url: str) -> HttpResponse:
        return HttpResponse(
            url=url,
            status_code=self.status_code,
            headers={},
            body=self.body,
            response_length=len(self.body),
            response_time=0.01,
        )

    def get(self, url: str, **kwargs) -> HttpResponse:
        self.calls.append(("GET", url, kwargs))
        return self._response(url)

    def request(self, method: str, url: str, **kwargs) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        return self._response(url)


def _baseline() -> BaselineResult:
    return BaselineResult(
        samples=[],
        median_time=0.01,
        mad_time=0.001,
        max_time=0.02,
        median_response_length=100.0,
        status_codes={200},
        similarity_scores=[0.99],
        is_dynamic=False,
        is_stable=True,
        normalized_bodies=["<html>hello world</html>"],
    )


def _obs(test_id: str, body: str, technique: str = "custom", status: int = 200):
    return CheckObservation(
        test_id=test_id,
        parameter="id",
        technique=technique,
        timestamp="2026-12-26T00:00:00+00:00",
        response=HttpResponse(
            url="http://192.168.1.10/?id=1",
            status_code=status,
            headers={},
            body=body,
            response_length=len(body),
            response_time=0.01,
        ),
        baseline_reference="stable=True",
        evidence={"payload": "1'", "context": "custom"},
    )


class TestNewContexts(unittest.TestCase):
    def test_config_lists_new_contexts(self) -> None:
        for ctx in ("like", "order_by", "in_clause"):
            self.assertIn(ctx, config.PAYLOAD_CONTEXTS)

    def test_error_cases_cover_new_contexts(self) -> None:
        like = cases.error_cases("auto", "like")
        self.assertTrue(like)
        self.assertTrue(all(c.context == "like" for c in like))
        self.assertTrue(any(c.input_value.endswith("%'") for c in like))

        order_by = cases.error_cases("auto", "order_by")
        self.assertTrue(all(c.context == "order_by" for c in order_by))

        in_clause = cases.error_cases("auto", "in_clause")
        self.assertEqual([c.input_value for c in in_clause], ["1)"])

    def test_boolean_cases_new_contexts(self) -> None:
        like = cases.boolean_cases("auto", "like")
        self.assertTrue(like)
        self.assertTrue(like[0].true_value.startswith("1%'"))

        in_clause = cases.boolean_cases("auto", "in_clause")
        self.assertTrue(in_clause[0].false_value.endswith("-- -"))

    def test_union_and_timing_new_contexts(self) -> None:
        union = cases.union_cases(2, "mysql", "in_clause")
        self.assertTrue(all(c.payload_template.startswith("1) UNION SELECT") for c in union))

        like = cases.union_cases(1, "auto", "like")
        self.assertTrue(like[0].payload_template.startswith("1%' UNION SELECT"))

        timing = cases.timing_cases("mysql", "like")
        self.assertTrue(all(c.input_value.startswith("1%' AND SLEEP(") for c in timing))

        numeric = cases.timing_cases("mssql", "order_by")
        self.assertTrue(all(c.input_value.startswith("1;") for c in numeric))

    def test_auto_keeps_union_budget_small(self) -> None:
        union = cases.union_cases(8, "auto", "auto")
        self.assertEqual(len(union), 24)
        self.assertEqual({c.context for c in union}, {"single_quote", "numeric", "paren2"})


class TestProbeCases(unittest.TestCase):
    def test_probe_cases_present(self) -> None:
        probes = cases.probe_cases("auto", "auto")
        self.assertEqual(len(probes), 4)
        self.assertTrue(all(p.technique == "error" for p in probes))
        self.assertEqual({p.probe for p in probes}, {"auth_bypass", "stacked"})

    def test_probe_cases_filtered_by_context(self) -> None:
        numeric = cases.probe_cases("auto", "numeric")
        self.assertEqual([c.test_id for c in numeric], ["auth_numeric_or"])

    def test_probe_check_returns_observations(self) -> None:
        req = FakeRequester()
        obs = probe_check.run(
            "http://192.168.1.10/?id=1",
            "id",
            ["id"],
            _baseline(),
            req,
            context="single_quote",
        )
        self.assertEqual(len(obs), 3)
        self.assertTrue(all(o.technique == "probe" for o in obs))
        self.assertEqual(obs[0].evidence["kind"], "probe")


class TestCustomPayloads(unittest.TestCase):
    def test_normalize_text_and_dedupe(self) -> None:
        result = payloads.normalize_custom_payloads("1'\n\n1'\n1 AND 1=1")
        self.assertEqual(result, ["1'", "1 AND 1=1"])

    def test_normalize_limit_and_control_chars(self) -> None:
        too_many = [f"p{i}" for i in range(config.MAX_CUSTOM_PAYLOADS + 1)]
        with self.assertRaises(payloads.PayloadError):
            payloads.normalize_custom_payloads(too_many)
        with self.assertRaises(payloads.PayloadError):
            payloads.normalize_custom_payloads(["1'\x00"])
        with self.assertRaises(payloads.PayloadError):
            payloads.normalize_custom_payloads("x" * (config.MAX_CUSTOM_PAYLOAD_LEN + 1))
        with self.assertRaises(payloads.PayloadError):
            payloads.normalize_custom_payloads(123)

    def test_load_payload_file_list_and_dict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            list_path = Path(tmp) / "pl.json"
            list_path.write_text(json.dumps(["1'", "1) OR 1=1"]), encoding="utf-8")
            self.assertEqual(payloads.load_payload_file(list_path), ["1'", "1) OR 1=1"])

            dict_path = Path(tmp) / "pl2.json"
            dict_path.write_text(json.dumps({"payloads": ["a'"]}), encoding="utf-8")
            self.assertEqual(payloads.load_payload_file(dict_path), ["a'"])

            bad_path = Path(tmp) / "bad.json"
            bad_path.write_text(json.dumps({"x": 1}), encoding="utf-8")
            with self.assertRaises(payloads.PayloadError):
                payloads.load_payload_file(bad_path)

            with self.assertRaises(payloads.PayloadError):
                payloads.load_payload_file(Path(tmp) / "missing.json")

    def test_custom_check_sends_each_payload(self) -> None:
        req = FakeRequester()
        obs = custom_check.run(
            "http://192.168.1.10/?id=1",
            "id",
            ["id"],
            _baseline(),
            req,
            payloads=["1'", "1) OR 1=1"],
        )
        self.assertEqual(len(obs), 2)
        self.assertEqual([o.test_id for o in obs], ["custom_01", "custom_02"])
        self.assertTrue(all(o.technique == "custom" for o in obs))
        self.assertEqual(len(req.calls), 2)

    def test_custom_check_skips_empty_payloads(self) -> None:
        req = FakeRequester()
        self.assertEqual(
            custom_check.run(
                "http://192.168.1.10/?id=1", "id", ["id"], _baseline(), req
            ),
            [],
        )
        self.assertEqual(req.calls, [])


class TestDetectorUpgrade(unittest.TestCase):
    SQL_ERROR = "You have an error in your SQL syntax"

    def test_single_custom_payload_error_is_potential(self) -> None:
        summary = detector.analyze(
            "id", _baseline(), [_obs("custom_01", self.SQL_ERROR)]
        )
        self.assertEqual(summary.status, "potential")
        self.assertTrue(
            any("custom payload triggered new mysql SQL error" in n for n in summary.confidence_notes)
        )

    def test_two_custom_payload_errors_are_likely(self) -> None:
        summary = detector.analyze(
            "id",
            _baseline(),
            [_obs("custom_01", self.SQL_ERROR), _obs("custom_02", self.SQL_ERROR)],
        )
        self.assertEqual(summary.status, "likely")
        self.assertTrue(
            any("custom payloads triggered new mysql SQL error" in n for n in summary.confidence_notes)
        )

    def test_waf_signal_on_blocked_status(self) -> None:
        observations = [
            _obs("err_quote_single", "Access denied", technique="error", status=403),
            _obs("err_backslash", "Access denied", technique="error", status=403),
        ]
        summary = detector.analyze("id", _baseline(), observations)
        waf = summary.evidence_summary.get("waf")
        self.assertIsNotNone(waf)
        self.assertTrue(waf["detected"])
        self.assertTrue(any("WAF or input filter suspected" in n for n in summary.confidence_notes))

    def test_no_waf_signal_on_normal_responses(self) -> None:
        summary = detector.analyze("id", _baseline(), [_obs("err_quote_single", "ok", technique="error")])
        self.assertNotIn("waf", summary.evidence_summary)


class TestServiceOptions(unittest.TestCase):
    def test_build_scan_options_parses_custom_payloads(self) -> None:
        opts = service._build_scan_options(
            {
                "url": "http://192.168.1.10/?id=1",
                "method": "GET",
                "custom_payloads": "1'\n1) OR 1=1",
            }
        )
        self.assertEqual(opts["custom_payloads"], ["1'", "1) OR 1=1"])

    def test_build_scan_options_rejects_bad_payload(self) -> None:
        with self.assertRaises(service.ScanValidationError):
            service._build_scan_options(
                {"method": "GET", "context": "like", "custom_payloads": ["1'\x00"]}
            )

    def test_build_scan_options_accepts_new_context(self) -> None:
        opts = service._build_scan_options(
            {"method": "GET", "context": "in_clause"}
        )
        self.assertEqual(opts["context"], "in_clause")


if __name__ == "__main__":
    unittest.main()
