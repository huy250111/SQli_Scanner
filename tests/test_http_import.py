"""Synthetic, entirely offline tests for importing one HTTP request."""
from __future__ import annotations

import base64
import json
import unittest
from unittest import mock

import config
from core.http_import import decode_request_base64, parse_http_request, preview_template
from core.target import RequestTemplate, TargetError


def request(target="/items?id=1", *, method="GET", body=b"", headers=(), newline=b"\r\n", version="HTTP/1.1", add_length=True):
    fields = [("Host", "127.0.0.1:8080"), *headers]
    if method == "POST" and add_length:
        fields.append(("Content-Length", str(len(body))))
    lines = [f"{method} {target} {version}".encode("ascii")]
    lines += [f"{name}: {value}".encode("latin1") for name, value in fields]
    return newline.join(lines) + newline * 2 + body


class TestHttpImport(unittest.TestCase):
    def test_origin_form_requires_explicit_scheme(self):
        with self.assertRaises(TargetError):
            parse_http_request(request())
        template = parse_http_request(request(), scheme="http")
        self.assertEqual(template.url, "http://127.0.0.1:8080/items?id=1")
        self.assertTrue(template.imported)

    def test_absolute_form_and_default_port(self):
        raw = b"GET https://example.test/items?id=1 HTTP/1.0\r\n\r\n"
        self.assertEqual(parse_http_request(raw).url, "https://example.test/items?id=1")
        raw = b"GET http://EXAMPLE.test/items HTTP/1.1\r\nHost: example.test:80\r\n\r\n"
        self.assertEqual(parse_http_request(raw).method, "GET")

    def test_ipv6_and_consistent_lf(self):
        raw = b"GET /items HTTP/1.1\nHost: [::1]:8080\n\n"
        self.assertEqual(parse_http_request(raw, scheme="https").url, "https://[::1]:8080/items")

    def test_host_or_scheme_conflicts(self):
        cases = [
            (b"GET http://example.test/x HTTP/1.1\r\nHost: other.test\r\n\r\n", None),
            (b"GET http://example.test:8080/x HTTP/1.1\r\nHost: example.test\r\n\r\n", None),
            (b"GET http://example.test/x HTTP/1.1\r\n\r\n", "https"), (request(), "ftp"),
        ]
        for raw, scheme in cases:
            with self.subTest(raw=raw), self.assertRaises(TargetError):
                parse_http_request(raw, scheme=scheme)

    def test_invalid_target_authority_and_request_line(self):
        cases = [
            b"GET /x HTTP/1.1\r\n\r\n", b"GET * HTTP/1.1\r\nHost: example.test\r\n\r\n",
            b"GET http://u:pass@example.test/x HTTP/1.1\r\n\r\n",
            b"GET http://example.test/x#fragment HTTP/1.1\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad.test:wrong\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad.test/path\r\n\r\n",
            b"GET /x HTTP/1.1\r\nHost: bad.test:99999\r\n\r\n",
        ]
        cases += [request(method=m, version=v) for m, v in [("PUT", "HTTP/1.1"), ("CONNECT", "HTTP/1.1"), ("GET", "HTTP/2"), ("get", "HTTP/1.1")]]
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(TargetError):
                parse_http_request(raw, scheme="http")

    def test_mixed_endings_folding_controls_and_duplicate_headers(self):
        cases = [
            b"GET /x HTTP/1.1\r\nHost: example.test\n\n",
            b"GET /x HTTP/1.1\r\nHost: example.test\r\n Fold: x\r\n\r\n",
            request(headers=[("X-Test", "a\x00b")]),
            request(headers=[("X-Test", "one"), ("x-test", "two")]),
            request(headers=[("Host", "127.0.0.1:8080")]),
        ]
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(TargetError):
                parse_http_request(raw, scheme="http")

    def test_transfer_and_content_encodings_rejected(self):
        for header in [("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "identity"), ("Content-Encoding", "gzip"), ("Content-Encoding", "identity")]:
            with self.subTest(header=header), self.assertRaises(TargetError):
                parse_http_request(request(headers=[header]), scheme="http")

    def test_get_body_pipelining_and_framing_ambiguity(self):
        cases = [
            request(body=b"x"), request(headers=[("Content-Length", "1")], body=b"x"), request() + request(),
            request(method="POST", body=b"x", add_length=False, headers=[("Content-Type", "application/json")]),
            request(method="POST", body=b"x", add_length=False, headers=[("Content-Length", "0")]),
            request(method="POST", add_length=False, headers=[("Content-Length", "1")]),
            request(headers=[("Content-Length", "0"), ("content-length", "0")]),
            request(headers=[("Content-Length", "+0")]), request(headers=[("Content-Length", "0,0")]),
        ]
        for raw in cases:
            with self.subTest(raw=raw), self.assertRaises(TargetError):
                parse_http_request(raw, scheme="http")

    def test_transport_and_connection_nominated_headers_removed(self):
        template = parse_http_request(request(headers=[
            ("Connection", "keep-alive, X-Transport"), ("X-Transport", "gone"), ("Keep-Alive", "timeout=5"),
            ("Proxy-Connection", "keep-alive"), ("TE", "trailers"), ("Trailer", "X-End"), ("Upgrade", "h2c"),
            ("X-Forwarded-Host", "different.test"), ("X-Trace", "kept"),
        ]), scheme="http")
        self.assertEqual(template.headers, {"X-Trace": "kept"})

    def test_credentials_default_drop_opt_in_and_proxy_always_dropped(self):
        raw = request(target="/items?access_token=URL_SENTINEL", headers=[
            ("Cookie", "sid=COOKIE_SENTINEL; preference=safe"), ("Authorization", "Bearer AUTH_SENTINEL"),
            ("Proxy-Authorization", "Basic PROXY_SENTINEL"), ("X-Api-Key", "KEY_SENTINEL"),
            ("X-Auth-Token", "TOKEN_SENTINEL"), ("X-Trace", "kept"),
        ])
        dropped = parse_http_request(raw, scheme="http")
        opted = parse_http_request(raw, scheme="http", include_credentials=True)
        self.assertEqual(dropped.headers, {"X-Trace": "kept"})
        self.assertIn("Authorization", opted.headers)
        self.assertNotIn("Proxy-Authorization", opted.headers)
        self.assertFalse(dropped.include_request_credentials)
        self.assertTrue(opted.include_request_credentials)
        for sentinel in ("COOKIE_SENTINEL", "AUTH_SENTINEL", "PROXY_SENTINEL", "KEY_SENTINEL", "URL_SENTINEL"):
            self.assertTrue(any(sentinel in value for value in dropped.sensitive_values), sentinel)

    def test_configured_sensitive_headers_dropped_case_insensitively(self):
        with mock.patch.object(config, "REDACT_HEADERS", (*config.REDACT_HEADERS, "X-Custom-Secret")):
            template = parse_http_request(request(headers=[("x-custom-secret", "PRIVATE_SENTINEL")]), scheme="http")
        self.assertEqual(template.headers, {})
        self.assertIn("PRIVATE_SENTINEL", template.sensitive_values)

    def test_form_unicode_blank_order_and_transport_content_type(self):
        template = parse_http_request(request(method="POST", body=b"name=H%E1%BA%A1&empty=&id=1", headers=[("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")]), scheme="http")
        self.assertEqual(list(template.data.items()), [("name", "Hạ"), ("empty", ""), ("id", "1")])
        self.assertEqual(template.content_type, "form")
        self.assertNotIn("Content-Type", template.headers)

    def test_empty_post_without_length_allowed(self):
        template = parse_http_request(request(method="POST", add_length=False), scheme="http")
        self.assertEqual((template.method, template.content_type, template.data), ("POST", "form", {}))

    def test_json_nested_unicode_and_empty_root_array(self):
        for value in ({"user": {"name": "Hạ"}, "id": 1}, []):
            with self.subTest(value=value):
                template = parse_http_request(request(method="POST", body=json.dumps(value, ensure_ascii=False).encode(), headers=[("Content-Type", "application/json; charset=utf-8")]), scheme="http")
                self.assertEqual(template.json_body, value)
                self.assertEqual(template.content_type, "json")

    def test_malformed_or_unsupported_body_errors_do_not_leak(self):
        cases = [
            (b"raw_SECRET_SENTINEL", "text/plain"), (b'{"id":1,"id":2}', "application/json"),
            (b'{"id":NaN}', "application/json"), (b'"SECRET_SENTINEL"', "application/json"),
            (b'{"id":"\xff"}', "application/json"), (b'id=%GGSECRET_SENTINEL', "application/x-www-form-urlencoded"),
            (b'id=%FF', "application/x-www-form-urlencoded"), (b'id=1&id=2', "application/x-www-form-urlencoded"),
            (b'id=1', "application/x-www-form-urlencoded; charset=iso-8859-1"),
        ]
        for body, content_type in cases:
            with self.subTest(body=body), self.assertRaises(TargetError) as caught:
                parse_http_request(request(method="POST", body=body, headers=[("Content-Type", content_type)]), scheme="http")
            self.assertNotIn("SECRET_SENTINEL", str(caught.exception))

    def test_binary_multipart_preserved(self):
        binary = b"\x00\xff\r\nfile\x80"
        body = (b'--bound\r\nContent-Disposition: form-data; name="title"\r\n\r\nhello\r\n'
                b'--bound\r\nContent-Disposition: form-data; name="upload"; filename="a.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'
                + binary + b'\r\n--bound--\r\n')
        template = parse_http_request(request(method="POST", body=body, headers=[("Content-Type", "multipart/form-data; boundary=bound")]), scheme="http")
        self.assertEqual([part.name for part in template.multipart_parts], ["title", "upload"])
        self.assertEqual(template.multipart_parts[1].content, binary)
        self.assertEqual(preview_template(template)["files_bytes"], len(binary))

    def test_input_header_limits_and_safe_errors(self):
        cases = [b"x" * 32769, request(headers=[("X-Large", "x" * 8193)]), request(headers=[(f"X-{i}", "x") for i in range(64)]), b"", "text", None]
        for raw in cases:
            with self.subTest(kind=type(raw).__name__), self.assertRaises(TargetError):
                parse_http_request(raw, scheme="http")
        with self.assertRaises(TargetError) as caught:
            parse_http_request(request(target="/PRIVATE_SENTINEL", headers=[("Bad Header", "SECRET_SENTINEL")]), scheme="http")
        self.assertNotIn("SENTINEL", str(caught.exception))

    def test_import_decode_preview_no_network(self):
        with mock.patch("socket.socket", side_effect=AssertionError("network forbidden")), mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS forbidden")):
            template = parse_http_request(decode_request_base64(base64.b64encode(request()).decode()), scheme="http")
            self.assertIn("query:id", preview_template(template)["points"])


class TestRequestBase64(unittest.TestCase):
    def test_round_trip_exact_limit(self):
        raw = bytes(range(256)) * 128
        self.assertEqual(decode_request_base64(base64.b64encode(raw).decode()), raw)

    def test_invalid_noncanonical_and_oversized(self):
        values = ["", "!!", "Zg", "Zg==\n", "Zg===", "Zh==", "é", None, "A" * 43696, base64.b64encode(b"x" * 32769).decode()]
        for value in values:
            with self.subTest(kind=type(value).__name__), self.assertRaises(TargetError):
                decode_request_base64(value)


class TestImportPreview(unittest.TestCase):
    def test_json_literal_pointer_and_root_array_labels(self):
        body = json.dumps({"literal/slash": 1, "literal.dot": "x", "nested": {"a/b~c": [True, None, {}]}}).encode()
        template = parse_http_request(request(method="POST", body=body, headers=[("Content-Type", "application/json"), ("X-Trace", "PRIVATE_VALUE")]), scheme="http")
        self.assertEqual(preview_template(template)["points"], ["query:id", "json:literal/slash", "json:literal.dot", "jsonptr:/nested/a~1b~0c/0", "jsonptr:/nested/a~1b~0c/1", "header:X-Trace", "path:0"])
        template = parse_http_request(request(method="POST", body=b'[{"id":1}]', headers=[("Content-Type", "application/json")]), scheme="http")
        self.assertIn("jsonptr:/0/id", preview_template(template)["points"])

    def test_preview_safe_structure_and_private_body_secrets(self):
        body = b'{"id":"BODY_SENTINEL","password":"BODY_SECRET_SENTINEL"}'
        template = parse_http_request(request(target="/items?access_token=URL_SENTINEL&id=QUERY_SENTINEL", method="POST", body=body, headers=[("Content-Type", "application/json"), ("Authorization", "Bearer AUTH_SENTINEL")]), scheme="http", include_credentials=True)
        preview = preview_template(template)
        self.assertNotIn("SENTINEL", json.dumps(preview))
        self.assertEqual(preview["url"], "http://127.0.0.1:8080/items")
        self.assertEqual((preview["parts_count"], preview["files_count"], preview["files_bytes"]), (0, 0, 0))
        self.assertTrue(preview["credentials_included"])
        self.assertIn("BODY_SECRET_SENTINEL", template.sensitive_values)

    def test_duplicate_multipart_text_not_candidate_and_file_same_name_allowed(self):
        parts = [("same", None, b"a"), ("same", None, b"b"), ("unique", None, b"x"), ("unique", "", b"y")]
        body = b""
        for name, filename, value in parts:
            disposition = f'Content-Disposition: form-data; name="{name}"'
            if filename is not None:
                disposition += f'; filename="{filename}"'
            body += b"--bound\r\n" + disposition.encode() + b"\r\n\r\n" + value + b"\r\n"
        body += b"--bound--\r\n"
        template = parse_http_request(request(method="POST", body=body, headers=[("Content-Type", "multipart/form-data; boundary=bound")]), scheme="http")
        preview = preview_template(template)
        self.assertEqual(preview["points"], ["query:id", "multipart:unique", "path:0"])
        self.assertEqual((preview["parts_count"], preview["files_count"], preview["files_bytes"]), (4, 1, 1))

    def test_secret_changed_labels_are_not_advertised_and_url_is_scrubbed(self):
        template = parse_http_request(request(target="/PATH_SENTINEL?PATH_SENTINEL=1&token=PATH_SENTINEL", headers=[("Authorization", "Bearer PATH_SENTINEL")]), scheme="http")
        preview = preview_template(template)
        self.assertNotIn("PATH_SENTINEL", json.dumps(preview))
        self.assertNotIn("query:***REDACTED***", preview["points"])

    def test_field_names_trimmed_by_selector_parser_are_not_advertised(self):
        body = b'{" id ":1,"normal":2}'
        template = parse_http_request(request(method="POST", body=body, headers=[("Content-Type", "application/json")]), scheme="http")
        self.assertNotIn("json: id ", preview_template(template)["points"])

    def test_malformed_preview_urls_raise_safe_target_error_without_network(self):
        urls = ["http://[", "http://PRIVATE_SENTINEL:invalid/x", "http://example.test:99999/x",
                "ftp://example.test/x", "/relative/path", "http:///missing", "http://example.test/\nPRIVATE_SENTINEL"]
        with mock.patch("socket.socket", side_effect=AssertionError("network forbidden")), mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS forbidden")):
            for url in urls:
                with self.subTest(url=url):
                    with self.assertRaises(TargetError) as caught:
                        preview_template(RequestTemplate(url=url))
                    self.assertNotIn("PRIVATE_SENTINEL", str(caught.exception))

    def test_candidate_count_bounded(self):
        body = json.dumps({f"field_{i}": i for i in range(256)}).encode()
        template = parse_http_request(request(method="POST", body=body, headers=[("Content-Type", "application/json")]), scheme="http")
        self.assertLessEqual(len(preview_template(template)["points"]), 128)


if __name__ == "__main__":
    unittest.main()
