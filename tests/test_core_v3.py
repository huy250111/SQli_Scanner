"""Offline unit tests for v3 core features: cookie/path points, csrf_rotate, probe."""

from __future__ import annotations

import json
import unittest
from unittest import mock

import config
from analyzer import detector
from checks import probe_check
from core.body import MultipartPart
from core.http_import import parse_http_request, preview_template
from core.models import BaselineResult, CheckObservation, HttpResponse
from core.requester import BudgetExhausted, Requester
from core.target import (
    RequestTemplate,
    TargetError,
    parse_point,
    send_built,
    validate_template_for_points,
)


def _resp(body: str = "ok", status: int = 200, url: str = "http://127.0.0.1:8080/x") -> HttpResponse:
    return HttpResponse(
        url=url,
        status_code=status,
        headers={},
        body=body,
        response_length=len(body),
        response_time=0.01,
    )


def _baseline(body: str = "<html>clean</html>", statuses: set[int] | None = None) -> BaselineResult:
    return BaselineResult(
        samples=[],
        median_time=0.01,
        mad_time=0.001,
        max_time=0.02,
        median_response_length=float(len(body)),
        status_codes=statuses or {200},
        similarity_scores=[0.99],
        is_dynamic=False,
        is_stable=True,
        normalized_bodies=[detector.normalizer.normalize(body, [])],
    )


class TestConfigV3(unittest.TestCase):
    def test_locations_and_batch_limits(self) -> None:
        self.assertIn("cookie", config.INJECTION_LOCATIONS)
        self.assertIn("path", config.INJECTION_LOCATIONS)
        self.assertEqual(config.MAX_BATCH_TARGETS, 20)
        self.assertEqual(config.MAX_BATCH_TOTAL_REQUESTS, 2000)


class TestCookieInjection(unittest.TestCase):
    def test_parse_point_cookie_valid_and_invalid(self) -> None:
        pt = parse_point("cookie:pref_id")
        self.assertEqual(pt.location, "cookie")
        self.assertEqual(pt.name, "pref_id")
        self.assertEqual(pt.label, "cookie:pref_id")
        for bad in ("cookie:", "cookie:bad name", "cookie:a;b", "cookie:a=b", "cookie:a\rb"):
            with self.subTest(bad=bad), self.assertRaises(TargetError):
                parse_point(bad)

    def test_cookie_replaces_only_target_pair_and_records_sensitive_value(self) -> None:
        tpl = RequestTemplate(
            url="http://127.0.0.1:8080/lab/cookie",
            headers={"Cookie": "session=SECRET_SID; pref_id=ORIG_PREF; theme=dark"},
            imported=False,
        )
        pt = parse_point("cookie:pref_id")
        tpl.validate_point(pt)
        self.assertEqual(tpl.original_value(pt), "ORIG_PREF")
        self.assertIn("ORIG_PREF", tpl.sensitive_values)
        self.assertIn("SECRET_SID", tpl.sensitive_values)

        built = tpl.build(pt, "1' OR '1'='1")
        self.assertEqual(
            built.headers["Cookie"],
            "session=SECRET_SID; pref_id=1' OR '1'='1; theme=dark",
        )
        # Template itself is not mutated.
        self.assertIn("pref_id=ORIG_PREF", tpl.headers["Cookie"])

    def test_cookie_rejects_control_chars_and_semicolon(self) -> None:
        tpl = RequestTemplate(
            url="http://127.0.0.1:8080/lab/cookie",
            headers={"Cookie": "pref_id=1"},
        )
        pt = parse_point("cookie:pref_id")
        for bad in ("1; admin=1", "1\r\nX-Injected: 1", "1\nfoo", "1\x00"):
            with self.subTest(bad=bad), self.assertRaises(TargetError):
                tpl.build(pt, bad)

    def test_cookie_imported_requires_opt_in_but_non_imported_allowed(self) -> None:
        manual = RequestTemplate(url="http://127.0.0.1:8080/lab/cookie", imported=False)
        built = manual.build(parse_point("cookie:pref_id"), "42")
        self.assertEqual(built.headers["Cookie"], "pref_id=42")

        imp_no_opt = RequestTemplate(
            url="http://127.0.0.1:8080/lab/cookie",
            imported=True,
            include_request_credentials=False,
        )
        with self.assertRaises(TargetError):
            imp_no_opt.validate_point(parse_point("cookie:pref_id"))

        imp_opt = RequestTemplate(
            url="http://127.0.0.1:8080/lab/cookie",
            headers={"Cookie": "pref_id=1"},
            imported=True,
            include_request_credentials=True,
        )
        built_opt = imp_opt.build(parse_point("cookie:pref_id"), "2")
        self.assertEqual(built_opt.headers["Cookie"], "pref_id=2")


class TestPathInjection(unittest.TestCase):
    def test_parse_point_path_valid_and_invalid(self) -> None:
        pt = parse_point("path:2")
        self.assertEqual((pt.location, pt.name, pt.label), ("path", "2", "path:2"))
        for bad in ("path:", "path:-1", "path:abc", "path:01", "path:+0"):
            with self.subTest(bad=bad), self.assertRaises(TargetError):
                parse_point(bad)

    def test_path_replaces_segment_and_quotes_safely(self) -> None:
        tpl = RequestTemplate(url="http://127.0.0.1:8080/lab/users/42/profile?tab=1")
        pt = parse_point("path:2")
        self.assertEqual(tpl.original_value(pt), "42")
        built = tpl.build(pt, "1' OR '1'='1")
        self.assertEqual(
            built.url,
            "http://127.0.0.1:8080/lab/users/1%27%20OR%20%271%27%3D%271/profile?tab=1",
        )
        traversal = tpl.build(pt, "../../etc/passwd")
        self.assertEqual(
            traversal.url,
            "http://127.0.0.1:8080/lab/users/..%2F..%2Fetc%2Fpasswd/profile?tab=1",
        )

    def test_path_out_of_range_and_trailing_slash(self) -> None:
        tpl = RequestTemplate(url="http://127.0.0.1:8080/a/b/")
        self.assertEqual(tpl.build(parse_point("path:1"), "x").url, "http://127.0.0.1:8080/a/x/")
        with self.assertRaises(TargetError):
            tpl.validate_point(parse_point("path:2"))

        root_tpl = RequestTemplate(url="http://127.0.0.1:8080/")
        with self.assertRaises(TargetError):
            root_tpl.validate_point(parse_point("path:0"))


class TestCsrfRotate(unittest.TestCase):
    def test_default_false_does_not_rotate(self) -> None:
        tpl = RequestTemplate(
            url="http://127.0.0.1:8080/lab/csrf-rotate",
            method="POST",
            content_type="form",
            data={"id": "1", "user_token": "initial"},
            csrf_field="user_token",
        )
        self.assertFalse(tpl.csrf_rotate)
        req = mock.Mock()
        built = tpl.build(parse_point("form:id"), "1'")
        send_built(req, built)
        req.get.assert_not_called()
        req.request.assert_called_once()
        self.assertEqual(req.request.call_args.kwargs["data"]["user_token"], "initial")

    def test_csrf_rotate_fetches_and_rebuilds_before_each_post(self) -> None:
        tokens = iter(["tok_one", "tok_two"])
        sent_tokens: list[str] = []

        class RotatingRequester:
            def __init__(self) -> None:
                self.sent = 0

            def get(self, url: str, **_kwargs) -> HttpResponse:
                self.sent += 1
                tok = next(tokens)
                return _resp(f'<input type="hidden" name="user_token" value="{tok}">', url=url)

            def request(self, method: str, url: str, **kwargs) -> HttpResponse:
                self.sent += 1
                sent_tokens.append(kwargs["data"]["user_token"])
                return _resp("ok", url=url)

        tpl = RequestTemplate(
            url="http://127.0.0.1:8080/lab/csrf-rotate",
            method="POST",
            content_type="form",
            data={"id": "1", "user_token": "stale"},
            csrf_field="user_token",
            csrf_rotate=True,
        )
        req = RotatingRequester()
        send_built(req, tpl.build(parse_point("form:id"), "1'"))
        send_built(req, tpl.build(parse_point("form:id"), "2'"))
        self.assertEqual(sent_tokens, ["tok_one", "tok_two"])
        self.assertEqual(req.sent, 4)

    def test_csrf_rotate_counts_in_budget_and_respects_cancel(self) -> None:
        tpl = RequestTemplate(
            url="http://10.0.0.1/lab/csrf-rotate",
            method="POST",
            content_type="form",
            data={"id": "1", "user_token": "stale"},
            csrf_field="user_token",
            csrf_rotate=True,
        )
        # Budget=1: GET consumes the only unit, POST raises BudgetExhausted.
        requester = Requester(delay=0, budget=1)
        try:
            mock_get_resp = mock.Mock(
                text='<input name="user_token" value="fresh_tok">',
                status_code=200,
                headers={},
            )
            with mock.patch("core.requester.scope.validate_url"), \
                    mock.patch.object(requester.session, "get", return_value=mock_get_resp):
                with self.assertRaises(BudgetExhausted):
                    send_built(requester, tpl.build(parse_point("form:id"), "1'"))
            self.assertEqual(requester.stats.sent, 1)
        finally:
            requester.session.close()

        # Cancel exception during GET aborts before POST.
        class _Cancelled(RuntimeError):
            pass

        cancel_req = mock.Mock()
        cancel_req.get.side_effect = _Cancelled("cancelled")
        with self.assertRaises(_Cancelled):
            send_built(cancel_req, tpl.build(parse_point("form:id"), "1'"))
        cancel_req.request.assert_not_called()

    def test_csrf_rotate_multipart(self) -> None:
        tpl = RequestTemplate(
            url="http://127.0.0.1:8080/upload",
            method="POST",
            content_type="multipart",
            multipart_parts=[MultipartPart("id", b"1"), MultipartPart("user_token", b"old")],
            csrf_field="user_token",
            csrf_rotate=True,
        )
        req = mock.Mock()
        req.get.return_value = _resp('<input name="user_token" value="new_mp_tok">')
        send_built(req, tpl.build(parse_point("multipart:id"), "1'"))
        files = req.request.call_args.kwargs["files"]
        self.assertEqual(files[1], ("user_token", (None, b"new_mp_tok")))


class TestPreviewTemplateV3(unittest.TestCase):
    def test_preview_lists_path_segments_and_cookies_only_when_credentials_included(self) -> None:
        raw = (
            b"GET /lab/users/42/profile?id=1 HTTP/1.1\r\n"
            b"Host: 127.0.0.1:8080\r\n"
            b"Cookie: sid=SUPER_SECRET_SID; pref_id=SECRET_PREF_VAL\r\n"
            b"\r\n"
        )
        without_creds = parse_http_request(raw, scheme="http", include_credentials=False)
        prev_no = preview_template(without_creds)
        self.assertIn("path:0", prev_no["points"])
        self.assertIn("path:2", prev_no["points"])
        self.assertFalse(any(p.startswith("cookie:") for p in prev_no["points"]))
        self.assertNotIn("SUPER_SECRET_SID", json.dumps(prev_no))
        self.assertNotIn("SECRET_PREF_VAL", json.dumps(prev_no))

        with_creds = parse_http_request(raw, scheme="http", include_credentials=True)
        prev_yes = preview_template(with_creds)
        self.assertIn("path:2", prev_yes["points"])
        self.assertIn("cookie:sid", prev_yes["points"])
        self.assertIn("cookie:pref_id", prev_yes["points"])
        self.assertNotIn("SUPER_SECRET_SID", json.dumps(prev_yes))
        self.assertNotIn("SECRET_PREF_VAL", json.dumps(prev_yes))

    def test_preview_omits_path_for_root_url(self) -> None:
        tpl = RequestTemplate(url="http://127.0.0.1:8080/?id=1")
        prev = preview_template(tpl)
        self.assertFalse(any(p.startswith("path:") for p in prev["points"]))


class TestProbeTechniqueAndDetector(unittest.TestCase):
    def test_probe_check_sets_technique_probe(self) -> None:
        req = mock.Mock()
        req.get.return_value = _resp("ok")
        obs = probe_check.run(
            "http://127.0.0.1:8080/?id=1",
            "id",
            ["id"],
            _baseline(),
            req,
            context="single_quote",
        )
        self.assertTrue(obs)
        self.assertTrue(all(o.technique == "probe" for o in obs))

    def test_detector_counts_probe_errors_and_exposes_probe_summary(self) -> None:
        bl = _baseline("<html>clean</html>", statuses={200})
        obs = [
            CheckObservation(
                test_id="probe_1",
                parameter="id",
                technique="probe",
                timestamp="2026-12-31T00:00:00Z",
                response=_resp("You have an error in your SQL syntax", status=500),
                baseline_reference="stable=True",
                evidence={"payload": "' OR '1'='1"},
            ),
            CheckObservation(
                test_id="probe_2",
                parameter="id",
                technique="probe",
                timestamp="2026-12-31T00:00:00Z",
                response=_resp("You have an error in your SQL syntax", status=200),
                baseline_reference="stable=True",
                evidence={"payload": "1; SELECT 1"},
            ),
            CheckObservation(
                test_id="probe_3",
                parameter="id",
                technique="probe",
                timestamp="2026-12-31T00:00:00Z",
                response=_resp("clean", status=302),
                baseline_reference="stable=True",
                evidence={"payload": "1"},
            ),
        ]
        summary = detector.analyze("id", bl, obs)
        self.assertEqual(summary.status, "likely")
        self.assertIn("mysql", summary.evidence_summary["new_errors"])
        self.assertEqual(
            summary.evidence_summary["probe"],
            {"count": 3, "errors": 2, "status_diffs": 2},
        )

    def test_detector_probe_summary_present_when_not_detected(self) -> None:
        bl = _baseline("<html>clean</html>", statuses={200})
        obs = [
            CheckObservation(
                test_id="probe_1",
                parameter="id",
                technique="probe",
                timestamp="2026-12-31T00:00:00Z",
                response=_resp("<html>clean</html>", status=200),
                baseline_reference="stable=True",
                evidence={"payload": "' OR '1'='1"},
            ),
        ]
        summary = detector.analyze("id", bl, obs)
        self.assertEqual(summary.status, "not_detected")
        self.assertEqual(
            summary.evidence_summary["probe"],
            {"count": 1, "errors": 0, "status_diffs": 0},
        )


if __name__ == "__main__":
    unittest.main()
