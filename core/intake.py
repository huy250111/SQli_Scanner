"""Shared, offline intake for CLI and Web: no scope resolution or HTTP here."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import config
from core.body import BodyError, MultipartPart, parse_json_body
from core.redaction import collect_body_secrets, collect_sensitive_values
from core.target import RequestTemplate, TargetError, validate_headers

_IMPORTED_CONFLICTS = frozenset({
    "url", "method", "content_type", "data", "json_data", "json", "headers",
    "cookie_file", "cookie_string", "cookie_pairs", "cookie_source_name",
})


def parse_headers_input(raw: Any) -> dict[str, str]:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, Mapping):
        pairs = list(raw.items())
    elif isinstance(raw, (str, list, tuple)):
        lines = raw.splitlines() if isinstance(raw, str) else list(raw)
        pairs = []
        for line in lines:
            if not isinstance(line, str):
                raise TargetError("invalid header input")
            if not line.strip():
                continue
            if ":" not in line:
                raise TargetError("header must use Name: value format")
            key, value = line.split(":", 1)
            # Strip framing spaces, not control characters hidden by strip().
            pairs.append((key.strip(" "), value.strip(" ")))
    else:
        raise TargetError("invalid header input")
    headers: dict[str, str] = {}
    seen: set[str] = set()
    for key, value in pairs:
        if not isinstance(key, str) or not isinstance(value, str):
            raise TargetError("header names and values must be strings")
        if key.casefold() in seen:
            raise TargetError("duplicate header name")
        seen.add(key.casefold())
        headers[key] = value
    validate_headers(headers)
    return headers


def _form_pairs(raw: Any) -> list[tuple[str, str]]:
    if raw is None or raw == "":
        return []
    if isinstance(raw, Mapping):
        source = raw.items()
    elif isinstance(raw, str):
        if raw.lstrip().startswith("{"):
            try:
                node = parse_json_body(raw)
            except BodyError as exc:
                raise TargetError("invalid form object") from exc
            if not isinstance(node, dict):
                raise TargetError("form fields must be an object")
            source = node.items()
        else:
            if re.search(r"%(?![0-9a-fA-F]{2})", raw):
                raise TargetError("invalid form percent encoding")
            try:
                source = parse_qsl(raw, keep_blank_values=True, encoding="utf-8", errors="strict", max_num_fields=128)
            except (ValueError, UnicodeError) as exc:
                raise TargetError("invalid form encoding or field count") from exc
    else:
        raise TargetError("form fields must be an object or encoded string")
    pairs: list[tuple[str, str]] = []
    for key, value in source:
        if not isinstance(key, str) or not key or re.search(r"[\x00-\x1f\x7f]", key):
            raise TargetError("invalid form field name")
        if not isinstance(value, (str, int, float, bool)) and value is not None:
            raise TargetError("nested values require JSON content type")
        text = "" if value is None else str(value)
        try:
            key.encode("utf-8", "strict")
            text.encode("utf-8", "strict")
        except UnicodeError:
            raise TargetError("invalid UTF-8 form field") from None
        pairs.append((key, text))
    return pairs


def parse_form_input(raw: Any) -> dict[str, str]:
    pairs = _form_pairs(raw)
    result: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise TargetError("duplicate form field name")
        result[key] = value
    return result


def build_template(payload: dict[str, Any]) -> RequestTemplate:
    """Build one validated canonical template. Missing URL is checked by callers."""
    if not isinstance(payload, dict):
        raise TargetError("request options must be an object")
    if "request_base64" in payload:
        if _IMPORTED_CONFLICTS.intersection(payload):
            raise TargetError("imported request conflicts with manual request or credential sources")
        include = payload.get("include_request_credentials", False)
        if not isinstance(include, bool):
            raise TargetError("include_request_credentials must be a boolean")
        scheme = payload.get("request_scheme")
        if scheme is not None and scheme not in ("http", "https"):
            raise TargetError("request scheme must be http or https")
        from core.http_import import decode_request_base64, parse_http_request
        template = parse_http_request(decode_request_base64(payload["request_base64"]),
                                      scheme=scheme, include_credentials=include)
        csrf = payload.get("csrf_field")
        if csrf is not None and not isinstance(csrf, str):
            raise TargetError("invalid csrf field")
        template.csrf_field = (csrf.strip() or None) if csrf is not None else None
        csrf_rotate = payload.get("csrf_rotate", False)
        if csrf_rotate is None:
            csrf_rotate = False
        if not isinstance(csrf_rotate, bool):
            raise TargetError("csrf_rotate must be a boolean")
        setattr(template, "csrf_rotate", csrf_rotate)
        template.validate()
        return template
    if "request_scheme" in payload or payload.get("include_request_credentials", False) is not False:
        raise TargetError("request import options require a request source")
    url = payload.get("url", "")
    if not isinstance(url, str):
        raise TargetError("URL must be a string")
    url = url.strip()
    if url:
        try:
            parsed = urlsplit(url)
            port = parsed.port
            if (parsed.scheme not in config.ALLOWED_SCHEMES or not parsed.hostname
                    or re.search(r"[\x00-\x20\x7f]", url) or "\\" in url
                    or (port is not None and not 1 <= port <= 65535)):
                raise ValueError
            url.encode("utf-8", "strict")
        except (ValueError, UnicodeError):
            raise TargetError("invalid target URL syntax") from None
    method = payload.get("method") or "GET"
    if not isinstance(method, str) or method.upper() not in config.ALLOWED_METHODS:
        raise TargetError("unsupported request method")
    method = method.upper()
    has_data = "data" in payload and payload["data"] is not None and payload["data"] != ""
    json_keys = [key for key in ("json_data", "json") if key in payload]
    if len(json_keys) > 1 or (has_data and json_keys):
        raise TargetError("conflicting request body sources")
    content_type = payload.get("content_type") or ("json" if json_keys else "form")
    if not isinstance(content_type, str) or content_type.lower() not in config.POST_CONTENT_TYPES:
        raise TargetError("unsupported request body encoding")
    content_type = content_type.lower()
    if method == "GET" and (has_data or json_keys):
        raise TargetError("request body requires POST")
    if json_keys and content_type != "json":
        raise TargetError("JSON body conflicts with selected content type")
    headers = parse_headers_input(payload.get("headers"))
    csrf = payload.get("csrf_field")
    if csrf is not None and not isinstance(csrf, str):
        raise TargetError("invalid csrf field")
    csrf_rotate = payload.get("csrf_rotate", False)
    if csrf_rotate is None:
        csrf_rotate = False
    if not isinstance(csrf_rotate, bool):
        raise TargetError("csrf_rotate must be a boolean")
    data: dict[str, str] = {}
    json_body: dict | list = {}
    multipart_parts: list[MultipartPart] = []
    try:
        if content_type == "json":
            raw_json = payload[json_keys[0]] if json_keys else (payload["data"] if has_data else {})
            json_body = parse_json_body(raw_json)
        elif content_type == "multipart":
            multipart_parts = [MultipartPart(name=k, content=v.encode("utf-8")) for k, v in _form_pairs(payload.get("data"))]
        else:
            data = parse_form_input(payload.get("data"))
        template = RequestTemplate(url=url.strip(), method=method, content_type=content_type,
                                   data=data, json_body=json_body, headers=headers,
                                   multipart_parts=multipart_parts,
                                   csrf_field=(csrf.strip() or None) if csrf is not None else None)
        setattr(template, "csrf_rotate", csrf_rotate)
        template.sensitive_values = tuple(dict.fromkeys(
            collect_sensitive_values(template.url, headers) + collect_body_secrets(data) +
            collect_body_secrets(json_body) + collect_body_secrets(multipart_parts)))
        template.validate()
    except (BodyError, UnicodeError) as exc:
        raise TargetError("invalid request body") from exc
    return template
