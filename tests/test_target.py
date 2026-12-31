"""Tests for injection-point parsing and request template building."""

from __future__ import annotations

import unittest
from unittest import mock

from core.models import HttpResponse
from core.target import (
    RequestTemplate,
    TargetError,
    normalize_points,
    parse_point,
    validate_template_for_points,
)


class _FakeRequester:
    def __init__(self, body: str) -> None:
        self.body = body

    def get(self, url: str, **_kwargs):
        return HttpResponse(
            url=url,
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=self.body,
            response_length=len(self.body),
            response_time=0.01,
        )


class TestTarget(unittest.TestCase):
    def test_parse_point_labels_and_locations(self) -> None:
        self.assertEqual(parse_point("id").label, "id")
        self.assertEqual(parse_point("query:id").location, "query")
        self.assertEqual(parse_point("query:id").label, "id")
        self.assertEqual(parse_point("form:id").label, "form:id")
        self.assertEqual(parse_point("json:user.name").label, "json:user.name")
        self.assertEqual(parse_point("header:X-Forwarded-For").name, "X-Forwarded-For")

    def test_parse_point_default_location_and_errors(self) -> None:
        self.assertEqual(parse_point("id", "form").label, "form:id")
        for bad in ("", "id\x00x", "header:bad header", "path:-1"):
            with self.assertRaises(TargetError):
                parse_point(bad)
        with self.assertRaises(TargetError):
            parse_point("id", "unknown")

    def test_normalize_points_rejects_duplicates(self) -> None:
        points = normalize_points("id", "form")
        self.assertEqual(points[0].label, "form:id")
        with self.assertRaises(TargetError):
            normalize_points(["id", "query:id"])
        with self.assertRaises(TargetError):
            normalize_points("id, form:id", "form")
        with self.assertRaises(TargetError):
            normalize_points([])

    def test_get_query_preserves_other_params(self) -> None:
        tpl = RequestTemplate(url="http://10.0.0.1/x?id=1&Submit=Submit")
        point = parse_point("id")
        built = tpl.build(point, "1' AND '1'='1")
        self.assertEqual(built.method, "GET")
        self.assertIn("id=1%27+AND+%271%27%3D%271", built.url)
        self.assertIn("Submit=Submit", built.url)
        self.assertIsNone(built.data)
        self.assertIsNone(built.json_body)

    def test_get_header_injection(self) -> None:
        tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            headers={"X-Forwarded-For": "1.2.3.4", "X-Trace": "abc"},
        )
        built = tpl.build(parse_point("header:X-Forwarded-For"), "1'")
        self.assertEqual(built.method, "GET")
        self.assertEqual(built.headers["X-Forwarded-For"], "1'")
        self.assertEqual(built.headers["X-Trace"], "abc")

    def test_post_form_and_json_builds(self) -> None:
        form_tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            method="POST",
            content_type="form",
            data={"id": "1", "Submit": "Submit"},
        )
        built = form_tpl.build(parse_point("form:id"), "1'")
        self.assertEqual(built.method, "POST")
        self.assertEqual(built.data["id"], "1'")
        self.assertEqual(built.data["Submit"], "Submit")
        self.assertIsNone(built.json_body)

        json_tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            method="POST",
            content_type="json",
            json_body={"id": "1", "nested": {"keep": True}},
        )
        built = json_tpl.build(parse_point("json:id"), "1'")
        self.assertEqual(built.method, "POST")
        self.assertEqual(built.json_body["id"], "1'")
        self.assertEqual(built.json_body["nested"], {"keep": True})
        self.assertIsNone(built.data)

    def test_form_and_json_require_matching_post(self) -> None:
        get_tpl = RequestTemplate(url="http://10.0.0.1/x", method="GET")
        with self.assertRaises(TargetError):
            get_tpl.validate_point(parse_point("form:id"))

        form_tpl = RequestTemplate(url="http://10.0.0.1/x", method="POST", content_type="form")
        with self.assertRaises(TargetError):
            form_tpl.validate_point(parse_point("json:id"))

    def test_validate_template_checks_query_allowlist_and_csrf_conflict(self) -> None:
        tpl = RequestTemplate(
            url="http://10.0.0.1/x?id=1",
            method="POST",
            content_type="form",
            data={"id": "1"},
        )
        validate_template_for_points(
            tpl.url, [parse_point("id"), parse_point("form:id")], tpl
        )

        missing = parse_point("missing")
        with self.assertRaises(Exception):
            validate_template_for_points(tpl.url, [missing], tpl)

        csrf_tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            method="POST",
            content_type="form",
            data={"id": "1"},
            csrf_field="id",
        )
        with self.assertRaises(TargetError):
            validate_template_for_points(csrf_tpl.url, [parse_point("form:id")], csrf_tpl)

    def test_csrf_token_extraction_form_and_json(self) -> None:
        html = (
            '<form><input type="hidden" name="user_token" '
            'value="tok&amp;123" /></form>'
        )
        tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            method="POST",
            content_type="form",
            data={"id": "1"},
            csrf_field="user_token",
        )
        self.assertTrue(tpl.fetch_csrf_token(_FakeRequester(html)))
        self.assertEqual(tpl.data["user_token"], "tok&123")

        json_tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            method="POST",
            content_type="json",
            json_body={"id": "1"},
            csrf_field="user_token",
        )
        self.assertTrue(json_tpl.fetch_csrf_token(_FakeRequester(html)))
        self.assertEqual(json_tpl.json_body["user_token"], "tok&123")

    def test_csrf_missing_returns_false(self) -> None:
        tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            method="POST",
            content_type="form",
            data={"id": "1"},
            csrf_field="user_token",
        )
        self.assertFalse(tpl.fetch_csrf_token(_FakeRequester("<form></form>")))

    def test_seed_points_only_adds_missing(self) -> None:
        tpl = RequestTemplate(
            url="http://10.0.0.1/x",
            method="POST",
            content_type="form",
            data={"id": "1"},
        )
        tpl.seed_points([parse_point("form:id"), parse_point("form:name")])
        self.assertEqual(tpl.data["id"], "1")
        self.assertEqual(tpl.data["name"], "1")


if __name__ == "__main__":
    unittest.main()
