"""Offline contracts for shared intake and safe output."""
from __future__ import annotations

import base64
import copy
import json
import unittest
from unittest import mock

from core.intake import build_template, parse_form_input, parse_headers_input
from core.redaction import scrub
from core.target import TargetError


class TestSharedIntake(unittest.TestCase):
    def test_json_from_data_preserves_nested_types(self):
        payload = {"url": "http://10.0.0.1/x", "method": "POST", "content_type": "json",
                   "data": '{"items":[{"id":2}],"flag":false,"n":null}'}
        original = copy.deepcopy(payload)
        template = build_template(payload)
        self.assertEqual(template.json_body, {"items": [{"id": 2}], "flag": False, "n": None})
        self.assertEqual(payload, original)

    def test_root_array_and_empty_json_are_not_lost(self):
        for value in ([], {}, [1, False, None]):
            with self.subTest(value=value):
                template = build_template({"url": "http://10.0.0.1/x", "method": "POST", "json_data": value})
                self.assertEqual(template.content_type, "json")
                self.assertEqual(template.json_body, value)
        with self.assertRaises(TargetError):
            build_template({"url": "http://10.0.0.1/x", "method": "GET", "json_data": []})

    def test_empty_json_selected_in_ui_defaults_to_object(self):
        template = build_template({"url": "http://10.0.0.1/x", "method": "POST",
                                   "content_type": "json", "data": None})
        self.assertEqual(template.json_body, {})

    def test_body_source_and_encoding_conflicts_rejected(self):
        for extra in ({"data": "id=1", "json_data": {"id": "2"}},
                      {"content_type": "form", "json_data": {"id": 1}},
                      {"content_type": "json", "json_data": "null"}):
            with self.subTest(extra=extra), self.assertRaises(TargetError):
                build_template({"url": "http://10.0.0.1/x", "method": "POST", **extra})

    def test_explicit_json_null_or_empty_text_is_rejected(self):
        for value in (None, "", "null", 3, True):
            with self.subTest(value=value), self.assertRaises(TargetError):
                build_template({"url": "http://10.0.0.1/x", "method": "POST", "json_data": value})

    def test_manual_multipart_text_only(self):
        template = build_template({"url": "http://10.0.0.1/x", "method": "POST",
                                   "content_type": "multipart", "data": "id=1&blank=&name=Ti%E1%BA%BFng"})
        self.assertEqual([p.name for p in template.multipart_parts], ["id", "blank", "name"])
        self.assertEqual(template.multipart_parts[-1].content.decode("utf-8"), "Tiếng")
        self.assertTrue(all(p.filename is None for p in template.multipart_parts))

    def test_form_duplicates_and_header_duplicates_do_not_silently_collapse(self):
        with self.assertRaises(TargetError):
            parse_form_input("id=1&id=2")
        with self.assertRaises(TargetError):
            parse_headers_input(["X-Test: one", "x-test: two"])
        with self.assertRaises(TargetError):
            parse_headers_input({"X-Test": "one\r\nInjected: bad"})

    def test_import_parses_without_network_and_manual_conflicts(self):
        raw = b"GET /x?id=1 HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"
        source = {"request_base64": base64.b64encode(raw).decode(), "request_scheme": "http"}
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("network forbidden")):
            template = build_template(source)
        self.assertTrue(template.imported)
        self.assertEqual(template.url, "http://10.0.0.1/x?id=1")
        for key, value in (("url", ""), ("method", "GET"), ("headers", {}),
                           ("data", ""), ("cookie_file", ""), ("cookie_string", "")):
            with self.subTest(key=key), self.assertRaises(TargetError):
                build_template({**source, key: value})

    def test_import_flags_strict_and_no_orphan_flags(self):
        for payload in ({"url": "http://10.0.0.1", "include_request_credentials": True},
                        {"url": "http://10.0.0.1", "request_scheme": "https"},
                        {"request_base64": "", "include_request_credentials": "false"}):
            with self.subTest(payload=payload), self.assertRaises(TargetError):
                build_template(payload)

    def test_deep_json_is_rejected_before_copying(self):
        value = []
        for _ in range(600):
            value = [value]
        with self.assertRaises(TargetError):
            build_template({"url": "http://10.0.0.1/x", "method": "POST", "json_data": value})

    def test_lone_surrogate_form_values_are_safe_validation_errors(self):
        for kind in ("form", "multipart"):
            with self.subTest(kind=kind), self.assertRaises(TargetError):
                build_template({"url": "http://10.0.0.1/x", "method": "POST",
                                "content_type": kind, "data": {"id": "\ud800"}})

    def test_manual_url_syntax_is_validated_without_network(self):
        for url in ("http://[", "http://10.0.0.1:bad", "http://", "ftp://10.0.0.1/x"):
            with self.subTest(url=url), self.assertRaises(TargetError), \
                    mock.patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")):
                build_template({"url": url})

    def test_validation_errors_do_not_echo_input(self):
        sentinel = "private-sentinel-234"
        for extra in ({"headers": sentinel}, {"method": sentinel}, {"content_type": sentinel}):
            with self.subTest(extra=extra):
                try:
                    build_template({"url": "http://10.0.0.1", **extra})
                except TargetError as exc:
                    self.assertNotIn(sentinel, str(exc))
                else:
                    self.fail("invalid source accepted")


class TestOutputScrubbing(unittest.TestCase):
    def test_nested_headers_url_userinfo_and_known_excerpts(self):
        sentinel = "private-sentinel-234"
        raw = {"headers": {"AUTHORIZATION": "Bearer " + sentinel, "X-Trace": "keep"},
               "url": "http://user:pass@10.0.0.1/x?id=1&access_token=" + sentinel,
               "evidence": [{"response_excerpt": "reflected " + sentinel}],
               "error": "failed http://10.0.0.1/x?password=hidden&ok=1"}
        result = scrub(raw, (sentinel,))
        encoded = json.dumps(result)
        self.assertNotIn(sentinel, encoded)
        self.assertNotIn("user:pass", encoded)
        self.assertNotIn("password=hidden", encoded)
        self.assertEqual(result["headers"]["X-Trace"], "keep")
        self.assertIn("id=1", result["url"])
        self.assertIn(sentinel, raw["evidence"][0]["response_excerpt"])

    def test_credentials_equal_schema_words_do_not_rename_api_keys(self):
        for secret in ("parameter", "status", "url", "summaries"):
            raw = {"summaries": [{"parameter": "id", "status": "potential"}],
                   "url": "http://10.0.0.1/x", "error": "echo " + secret,
                   "headers": {"Authorization": "Bearer " + secret}}
            result = scrub(raw, (secret,))
            self.assertEqual(set(result), set(raw))
            self.assertIn("parameter", result["summaries"][0])
            self.assertIn("status", result["summaries"][0])
            self.assertNotIn(secret, result["error"])
            self.assertEqual(result["headers"]["Authorization"], "***REDACTED***")

    def test_encoded_secret_variants_and_multiline_headers(self):
        secret = "private token/+23"
        from urllib.parse import quote, quote_plus
        for value in (secret, quote(secret, safe=""), quote_plus(secret)):
            self.assertNotIn(value, scrub("echo " + value, (secret,)))
        self.assertNotIn("sensitive-value", scrub("Authorization: sensitive-value\r\nX-Test: keep"))


if __name__ == "__main__":
    unittest.main()
