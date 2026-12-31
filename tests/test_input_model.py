"""Offline coverage of strict bodies and the canonical request model."""
from __future__ import annotations

import hashlib
import unittest
from unittest import mock

import requests

import config
from core.body import BodyError, MultipartPart, parse_json_body, parse_multipart
from core.requester import BudgetExhausted, Requester
from core.target import (
    RequestTemplate, TargetError, normalize_points, parse_point, send_built,
    validate_headers, validate_template_for_points,
)


def multipart_body(parts, boundary="fixture"):
    result = bytearray()
    for name, content, filename in parts:
        result.extend(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"'.encode())
        if filename is not None:
            result.extend(f'; filename="{filename}"'.encode())
        result.extend(b"\r\n\r\n" + content + b"\r\n")
    result.extend(f"--{boundary}--\r\n".encode())
    return bytes(result)


class TestStrictJsonBody(unittest.TestCase):
    def test_preserves_nested_scalar_types_and_empty_roots(self):
        value = parse_json_body('{"items":[1,2.5,true,null,{"name":"Việt"}]}')
        self.assertEqual(value, {"items": [1, 2.5, True, None, {"name": "Việt"}]})
        self.assertEqual(parse_json_body("{}"), {})
        self.assertEqual(parse_json_body("[]"), [])

    def test_rejects_duplicate_keys_nonfinite_scalar_and_malformed(self):
        for raw in ('{"a":1,"a":2}', '{"a":{"x":1,"x":2}}', 'NaN', '[Infinity]',
                    '{"x":1e999}', '1', 'null', '"text"', '{'):
            with self.subTest(raw=raw), self.assertRaises(BodyError):
                parse_json_body(raw)

    def test_rejects_invalid_in_memory_json(self):
        cyclic = []
        cyclic.append(cyclic)
        for raw in ({"x": float("nan")}, {1: "bad"}, {"x": (1, 2)}, cyclic):
            with self.subTest(raw=type(raw)), self.assertRaises(BodyError):
                parse_json_body(raw)

    def test_depth_is_bounded(self):
        valid = "[" * config.MAX_JSON_DEPTH + "0" + "]" * config.MAX_JSON_DEPTH
        parse_json_body(valid)
        with self.assertRaises(BodyError):
            parse_json_body("[" + valid + "]")

    def test_returns_detached_body(self):
        source = {"items": [{"id": 2}]}
        result = parse_json_body(source)
        result["items"][0]["id"] = "changed"
        self.assertEqual(source["items"][0]["id"], 2)

    def test_errors_do_not_echo_input(self):
        sentinel = "SECRET_BODY_SENTINEL"
        with self.assertRaises(BodyError) as caught:
            parse_json_body('{"' + sentinel + '":NaN}')
        self.assertNotIn(sentinel, str(caught.exception))


class TestJsonPointerModel(unittest.TestCase):
    def template(self, body, **kwargs):
        return RequestTemplate("http://10.0.0.1/x", method="POST", content_type="json",
                               json_body=body, **kwargs)

    def test_nested_pointer_replaces_only_selected_scalar(self):
        body = {"users": [{"id": 7, "enabled": True, "other": None}], "count": 2.5}
        template = self.template(body)
        built = template.build(parse_point("jsonptr:/users/0/id"), "payload")
        self.assertEqual(built.json_body["users"][0], {"id": "payload", "enabled": True, "other": None})
        self.assertEqual(built.json_body["count"], 2.5)
        self.assertEqual(body["users"][0]["id"], 7)

    def test_root_array_boolean_null_and_escape(self):
        template = self.template([{"a/b": {"~key": False}}, None])
        point = parse_point("jsonptr:/0/a~1b/~0key")
        self.assertEqual(template.original_value(point), "False")
        built = template.build(point, "payload")
        self.assertEqual(built.json_body, [{"a/b": {"~key": "payload"}}, None])
        self.assertIsNone(template.build().json_body[1])

    def test_literal_dot_and_slash_remain_literal(self):
        template = self.template({"user.name": "literal", "a/b": 1, "user": {"name": "nested"}})
        built = template.build(parse_point("json:user.name"), "changed")
        self.assertEqual(built.json_body["user.name"], "changed")
        self.assertEqual(built.json_body["user"]["name"], "nested")
        self.assertEqual(template.build(parse_point("json:a/b"), "slash").json_body["a/b"], "slash")

    def test_builds_are_deeply_detached(self):
        template = self.template({"a": [{"id": 1}, {"id": 2}]})
        first = template.build(parse_point("jsonptr:/a/0/id"), "one")
        first.json_body["a"][1]["id"] = "external change"
        second = template.build(parse_point("jsonptr:/a/0/id"), "two")
        self.assertEqual(second.json_body["a"], [{"id": "two"}, {"id": 2}])
        self.assertEqual(template.json_body["a"], [{"id": 1}, {"id": 2}])

    def test_rejects_bad_paths_indices_containers_and_missing_paths(self):
        template = self.template({"a": [0], "obj": {"leaf": 1}})
        for spec in ("jsonptr:/a/-1", "jsonptr:/a/01", "jsonptr:/a/+0", "jsonptr:/a/1",
                     "jsonptr:/a/-", "jsonptr:/a/0/missing", "jsonptr:/obj", "jsonptr:/missing",
                     "jsonptr:/a~2", "jsonptr:#/a", "jsonptr:a", "json:obj"):
            with self.subTest(spec=spec), self.assertRaises(TargetError):
                template.build(parse_point(spec), "payload")

    def test_root_list_does_not_allow_legacy_json_or_csrf(self):
        template = self.template([])
        with self.assertRaises(TargetError):
            template.seed_points([parse_point("json:id")])
        with self.assertRaises(TargetError):
            self.template([], csrf_field="token").validate()

    def test_only_legacy_json_seeds_missing_key(self):
        template = self.template({})
        template.seed_points([parse_point("json:id")])
        self.assertEqual(template.json_body, {"id": "1"})
        with self.assertRaises(TargetError):
            template.seed_points([parse_point("jsonptr:/missing")])
        self.assertNotIn("missing", template.json_body)

    def test_pointer_and_literal_aliases_are_rejected(self):
        template = self.template({"a/b": "1"})
        with self.assertRaises(TargetError):
            validate_template_for_points(template.url, normalize_points(["json:a/b", "jsonptr:/a~1b"]), template)

    def test_pointer_cannot_bypass_csrf_conflict(self):
        template = self.template({"token": "secret"}, csrf_field="token")
        with self.assertRaises(TargetError):
            validate_template_for_points(template.url, [parse_point("jsonptr:/token")], template)
        with self.assertRaises(TargetError):
            template.build(parse_point("jsonptr:/token"), "overwrite")

    def test_payload_lone_surrogate_is_rejected_safely(self):
        template = self.template({"id": "1"})
        with self.assertRaises(TargetError):
            template.build(parse_point("json:id"), "\ud800")

    def test_empty_array_and_object_are_actual_json_bodies(self):
        self.assertEqual(self.template([]).build().json_body, [])
        self.assertEqual(self.template({}).build().json_body, {})


class TestMultipartModel(unittest.TestCase):
    def test_parse_keeps_binary_order_empty_and_unicode(self):
        binary = b"\x00\xff\r\n\x80file\x00"
        raw = multipart_body([("name", "Việt".encode(), None), ("name", binary, "blob.bin"), ("empty", b"", None)])
        parts = parse_multipart(raw, "multipart/form-data; boundary=fixture")
        self.assertEqual([(p.name, p.filename) for p in parts], [("name", None), ("name", "blob.bin"), ("empty", None)])
        self.assertEqual(parts[1].content, binary)
        self.assertEqual(parts[2].content, b"")
        with self.assertRaises(Exception):
            parts[0].name = "changed"

    def test_file_with_empty_filename_is_still_file(self):
        parts = parse_multipart(multipart_body([("field", b"bytes", "")]), "multipart/form-data; boundary=fixture")
        self.assertEqual(parts[0].filename, "")
        template = RequestTemplate("http://10.0.0.1/", method="POST", content_type="multipart", multipart_parts=parts)
        with self.assertRaises(TargetError):
            template.build(parse_point("multipart:field"), "payload")

    def test_unique_text_selection_keeps_same_name_file_and_encoder_order(self):
        binary = b"\x00\xffbinary\r\n"
        parts = [MultipartPart("field", b"one"), MultipartPart("field", binary, "a.bin", "application/octet-stream"),
                 MultipartPart("empty", b""), MultipartPart("other", b"a"), MultipartPart("other", b"b")]
        template = RequestTemplate("http://10.0.0.1/", method="POST", content_type="multipart", multipart_parts=parts,
                                   headers={"Content-Type": "multipart/form-data; boundary=old", "Content-Length": "999"})
        built = template.build(parse_point("multipart:field"), "Việt")
        self.assertIsNone(built.data)
        self.assertIsNone(built.json_body)
        self.assertEqual([name for name, _value in built.files], ["field", "field", "empty", "other", "other"])
        prepared = requests.Request("POST", template.url, headers=built.headers, data=built.data, files=built.files).prepare()
        encoded = parse_multipart(prepared.body, prepared.headers["Content-Type"])
        self.assertEqual(encoded[0].content, "Việt".encode())
        self.assertEqual(hashlib.sha256(encoded[1].content).digest(), hashlib.sha256(binary).digest())
        self.assertEqual(encoded[2].content, b"")
        self.assertEqual(parts[0].content, b"one")
        self.assertEqual(len(encoded), 5)

    def test_rejects_ambiguous_missing_file_only_and_non_utf8_selection(self):
        parts = [MultipartPart("dup", b"a"), MultipartPart("dup", b"b"), MultipartPart("file", b"x", "file"), MultipartPart("binarytext", b"\xff")]
        template = RequestTemplate("http://10.0.0.1/", method="POST", content_type="multipart", multipart_parts=parts)
        for name in ("dup", "missing", "file", "binarytext"):
            with self.subTest(name=name), self.assertRaises(TargetError):
                template.build(parse_point("multipart:" + name), "payload")
        self.assertIsNotNone(template.build().files)

    def test_multipart_csrf_replaces_only_unique_text_and_protects_it(self):
        template = RequestTemplate("http://10.0.0.1/", method="POST", content_type="multipart", csrf_field="token",
                                   multipart_parts=[MultipartPart("token", b"old"), MultipartPart("token", b"file", "file")])
        response = mock.Mock(ok=True, body='<input type="hidden" name="token" value="new&amp;value">')
        requester = mock.Mock()
        requester.get.return_value = response
        self.assertTrue(template.fetch_csrf_token(requester))
        self.assertEqual([p.content for p in template.multipart_parts], [b"new&value", b"file"])
        with self.assertRaises(TargetError):
            template.build(parse_point("multipart:token"), "payload")

    def test_rejects_metadata_requests_cannot_preserve(self):
        for name, filename in (("quote\"name", None), ("back\\name", None), ("file", "a\"b"), ("file", "a\\b")):
            template = RequestTemplate("http://10.0.0.1/", method="POST", content_type="multipart",
                                       multipart_parts=[MultipartPart(name, b"x", filename)])
            with self.subTest(name=name, filename=filename), self.assertRaises(TargetError):
                template.build()

    def test_limits_bound_parts_files_and_raw_size(self):
        for parts in ([('x', b'', None)] * (config.MAX_MULTIPART_PARTS + 1),
                      [('file', b'x' * (config.MAX_MULTIPART_FILE_BYTES + 1), 'a.bin')],
                      [('text', b'x' * config.MAX_HTTP_REQUEST_BYTES, None)]):
            with self.subTest(count=len(parts)), self.assertRaises(BodyError):
                parse_multipart(multipart_body(parts), "multipart/form-data; boundary=fixture")

    def test_rejects_malformed_boundary_headers_encoding_and_nesting(self):
        valid = multipart_body([("x", b"a", None)])
        invalid = [valid[:-16], valid.replace(b'name="x"', b'name="x"; name="y"'),
                   valid.replace(b'\r\n\r\n', b'\r\nContent-Transfer-Encoding: base64\r\n\r\n'),
                   valid.replace(b'\r\n\r\n', b'\r\nContent-Type: multipart/mixed; boundary=nested\r\n\r\n'),
                   valid.replace(b'name="x"', b'name="x\x00"'),
                   valid.replace(b'\r\n\r\n', b'\r\nContent-Disposition: form-data; name="y"\r\n\r\n')]
        for body in invalid:
            with self.subTest(body=body[:35]), self.assertRaises(BodyError):
                parse_multipart(body, "multipart/form-data; boundary=fixture")
        for content_type in ('multipart/form-data', 'multipart/form-data; boundary="bad\r\nname"',
                             'multipart/form-data; boundary=x; boundary=y'):
            with self.assertRaises(BodyError):
                parse_multipart(valid, content_type)


class TestHeaderAndTransportSafety(unittest.TestCase):
    def test_constructor_closes_session_if_cookie_loading_fails(self):
        session = mock.Mock()
        with mock.patch("core.requester.requests.Session", return_value=session), \
                mock.patch.object(Requester, "_load_cookies", side_effect=RuntimeError("read failed")):
            with self.assertRaises(RuntimeError):
                Requester(cookie_file="fixture-do-not-read")
        session.close.assert_called_once_with()

    def test_requester_scrubs_known_secrets_from_exception_and_redirect_log(self):
        requester = Requester(delay=0, budget=2)
        requester.sensitive_values = ("SYNTHETIC_TOKEN",)
        try:
            with mock.patch("core.requester.scope.validate_url"), \
                    mock.patch.object(requester.session, "get", side_effect=requests.ConnectionError("SYNTHETIC_TOKEN")):
                response = requester.get("http://10.0.0.1/", retry=False)
                self.assertNotIn("SYNTHETIC_TOKEN", response.error)
            from core.scope import ScopeError
            response = mock.Mock(text="", status_code=302, headers={"Location": "http://8.8.8.8/SYNTHETIC_TOKEN"})
            with mock.patch("core.requester.scope.validate_url"), \
                    mock.patch("core.requester.scope.validate_redirect", side_effect=ScopeError("out of scope")), \
                    mock.patch.object(requester.session, "get", return_value=response), \
                    self.assertLogs("core.requester", level="WARNING") as logged:
                with self.assertRaises(ScopeError):
                    requester.get("http://10.0.0.1/SYNTHETIC_TOKEN", retry=False)
            self.assertNotIn("SYNTHETIC_TOKEN", " ".join(logged.output))
        finally:
            requester.session.close()

    def test_header_names_values_aliases_and_limits(self):
        for headers in ({"X-Test": "secret\r\nInjected: value"}, {"X-Test": "x\x00"},
                        {"Bad Header": "x"}, {"X-Test": "a", "x-test": "b"},
                        {"X-Test": "Việt"}, {"X-Test": "x" * config.MAX_HTTP_HEADER_LINE_BYTES},
                        {f"X-{n}": "a" for n in range(config.MAX_HTTP_HEADERS + 1)}):
            with self.subTest(count=len(headers)), self.assertRaises(TargetError):
                validate_headers(headers)

    def test_forbidden_header_injection_and_case_insensitive_aliases(self):
        template = RequestTemplate("http://10.0.0.1/", headers={"Connection": "X-Hop"})
        for name in ("Host", "Content-Length", "Content-Type", "Transfer-Encoding", "Connection", "X-Hop",
                     "Proxy-Authorization", "X-Forwarded-Host", "X-Original-URL"):
            with self.subTest(name=name), self.assertRaises(TargetError):
                template.build(parse_point("header:" + name), "value")
        with self.assertRaises(TargetError):
            normalize_points(["header:X-Test", "header:x-test"])

    def test_header_replacement_uses_existing_case_and_revalidates_payload(self):
        template = RequestTemplate("http://10.0.0.1/", headers={"X-Test": "old"})
        self.assertEqual(template.build(parse_point("header:x-test"), "new").headers, {"X-Test": "new"})
        with self.assertRaises(TargetError) as caught:
            template.build(parse_point("header:x-test"), "SECRET_SENTINEL\r\nX: bad")
        self.assertNotIn("SECRET_SENTINEL", str(caught.exception))

    def test_imported_credentials_require_opt_in(self):
        with self.assertRaises(TargetError):
            validate_headers({"Authorization": "secret"}, imported=True)
        validate_headers({"Authorization": "secret"}, imported=True, include_credentials=True)
        template = RequestTemplate("http://10.0.0.1/", imported=True)
        with self.assertRaises(TargetError):
            template.build(parse_point("header:Authorization"), "payload")
        with self.assertRaises(TargetError):
            validate_headers({"Proxy-Authorization": "secret"}, imported=True, include_credentials=True)

    def test_imported_credential_aliases_cannot_be_readded_without_opt_in(self):
        from core.http_import import parse_http_request
        for name in ("X-Session-Token", "x_session_token", "Auth-Token", "X-Api_Key"):
            raw = ("GET http://10.0.0.1/ HTTP/1.1\r\n" + name + ": SENTINEL\r\n\r\n").encode("ascii")
            template = parse_http_request(raw)
            with self.subTest(name=name):
                self.assertFalse(any(key.casefold() == name.casefold() for key in template.headers))
                with self.assertRaises(TargetError):
                    validate_headers({name: "SENTINEL"}, imported=True)
                with self.assertRaises(TargetError):
                    template.build(parse_point("header:" + name), "PAYLOAD")
                opted_in = parse_http_request(raw, include_credentials=True)
                built = opted_in.build(parse_point("header:" + name), "PAYLOAD")
                self.assertIn("PAYLOAD", built.headers.values())
                validate_headers({name: "SENTINEL"}, imported=True, include_credentials=True)

    def test_send_built_only_passes_files_for_multipart(self):
        requester = mock.Mock()
        template = RequestTemplate("http://10.0.0.1/", method="POST", content_type="multipart", multipart_parts=[MultipartPart("x", b"a")])
        built = template.build()
        send_built(requester, built)
        self.assertEqual(requester.request.call_args.kwargs["files"], built.files)
        requester.reset_mock()
        send_built(requester, RequestTemplate("http://10.0.0.1/").build())
        self.assertNotIn("files", requester.get.call_args.kwargs)

    def test_requester_keeps_post_no_retry_budget_and_multipart_order(self):
        requester = Requester(delay=0, budget=1)
        files = [("text", (None, b"a")), ("file", ("file.bin", b"\x00\xff"))]
        try:
            with mock.patch("core.requester.scope.validate_url"), mock.patch.object(requester.session, "request", side_effect=requests.ConnectionError("test")) as send:
                response = requester.request("POST", "http://10.0.0.1/", files=files)
                self.assertIsNotNone(response.error)
                self.assertEqual(send.call_count, 1)
                self.assertEqual(send.call_args.kwargs["files"], files)
                with self.assertRaises(BudgetExhausted):
                    requester.request("POST", "http://10.0.0.1/", files=files)
        finally:
            requester.session.close()

    def test_requester_refuses_auto_redirect_before_any_send(self):
        requester = Requester(delay=0, budget=1)
        try:
            with mock.patch("core.requester.scope.validate_url") as scope, mock.patch.object(requester.session, "get") as send:
                with self.assertRaises(ValueError):
                    requester.get("http://10.0.0.1/", allow_redirects=True)
                scope.assert_not_called()
                send.assert_not_called()
                self.assertEqual(requester.stats.sent, 0)
        finally:
            requester.session.close()


if __name__ == "__main__":
    unittest.main()
