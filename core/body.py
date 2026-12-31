"""Pure bounded JSON and multipart parsing; no network or local-file access."""
from __future__ import annotations

import copy
import json
import math
import re
from dataclasses import dataclass
from typing import Any

import config

_TOKEN_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_BOUNDARY_RE = re.compile(r"^[0-9A-Za-z'()+_,./:=? -]{1,70}$")


class BodyError(ValueError):
    """Unsupported or malformed body, with an input-safe diagnostic."""


@dataclass(frozen=True)
class MultipartPart:
    name: str
    content: bytes
    filename: str | None = None
    content_type: str | None = None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BodyError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise BodyError("non-finite JSON number")


def parse_json_body(raw: str | dict | list) -> dict | list:
    """Validate a JSON object/array without coercing scalar types or sharing it."""
    try:
        if isinstance(raw, str):
            raw.encode("utf-8", "strict")
            value = json.loads(raw, object_pairs_hook=_unique_object,
                               parse_constant=_reject_constant)
        elif isinstance(raw, (dict, list)):
            value = raw
        else:
            raise BodyError("JSON root must be an object or array")
        if not isinstance(value, (dict, list)):
            raise BodyError("JSON root must be an object or array")
        active: set[int] = set()

        def walk(node: Any, depth: int = 0) -> None:
            if isinstance(node, (dict, list)):
                if depth >= config.MAX_JSON_DEPTH or id(node) in active:
                    raise BodyError("JSON nesting limit exceeded")
                active.add(id(node))
                if isinstance(node, dict):
                    for key, child in node.items():
                        if not isinstance(key, str):
                            raise BodyError("JSON keys must be strings")
                        key.encode("utf-8", "strict")
                        walk(child, depth + 1)
                else:
                    for child in node:
                        walk(child, depth + 1)
                active.remove(id(node))
            elif isinstance(node, str):
                node.encode("utf-8", "strict")
            elif node is None or isinstance(node, (bool, int)):
                return
            elif isinstance(node, float):
                if not math.isfinite(node):
                    raise BodyError("non-finite JSON number")
            else:
                raise BodyError("unsupported JSON value")

        walk(value)
        return copy.deepcopy(value)
    except (ValueError, RecursionError, UnicodeError, TypeError) as exc:
        if isinstance(exc, BodyError):
            raise
        raise BodyError("invalid JSON body") from None


def _parameters(value: str) -> tuple[str, dict[str, str]]:
    """Parse the deliberately small MIME parameter subset without recovery."""
    if not isinstance(value, str) or _CONTROL_RE.search(value):
        raise BodyError("invalid multipart header")
    # Quoted semicolons and quoted-pair escapes are data, not separators.
    pieces: list[str] = []
    start = 0
    quoted = escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == ";" and not quoted:
            pieces.append(value[start:index].strip())
            start = index + 1
    if quoted or escaped:
        raise BodyError("invalid multipart parameter")
    pieces.append(value[start:].strip())
    main = pieces[0].casefold()
    params: dict[str, str] = {}
    for piece in pieces[1:]:
        if "=" not in piece:
            raise BodyError("invalid multipart parameter")
        name, raw = piece.split("=", 1)
        name, raw = name.strip().casefold(), raw.strip()
        if not _TOKEN_RE.fullmatch(name) or name in params or "*" in name:
            raise BodyError("ambiguous multipart parameter")
        if raw.startswith('"'):
            if len(raw) < 2 or not raw.endswith('"'):
                raise BodyError("invalid multipart parameter")
            inner = raw[1:-1]
            result: list[str] = []
            index = 0
            while index < len(inner):
                char = inner[index]
                if char == "\\":
                    index += 1
                    if index >= len(inner):
                        raise BodyError("invalid multipart parameter")
                    char = inner[index]
                elif char == '"':
                    raise BodyError("invalid multipart parameter")
                result.append(char)
                index += 1
            decoded = "".join(result)
        else:
            if not _TOKEN_RE.fullmatch(raw):
                raise BodyError("invalid multipart parameter")
            decoded = raw
        if _CONTROL_RE.search(decoded):
            raise BodyError("invalid multipart parameter")
        params[name] = decoded
    return main, params


def validate_multipart_parts(parts: list[MultipartPart]) -> None:
    if not isinstance(parts, list) or not parts or len(parts) > config.MAX_MULTIPART_PARTS:
        raise BodyError("multipart part limit exceeded or empty multipart body")
    file_bytes = total_bytes = 0
    for part in parts:
        if not isinstance(part, MultipartPart) or not isinstance(part.content, bytes):
            raise BodyError("invalid multipart part")
        if not isinstance(part.name, str) or not part.name or _CONTROL_RE.search(part.name):
            raise BodyError("invalid multipart field name")
        for text in (part.name, part.filename):
            if text is not None:
                if not isinstance(text, str) or _CONTROL_RE.search(text) or any(char in text for char in ('"', "\\")):
                    raise BodyError("invalid multipart filename")
                try:
                    text.encode("utf-8", "strict")
                except UnicodeError:
                    raise BodyError("invalid multipart name encoding") from None
        if part.content_type is not None:
            try:
                part.content_type.encode("ascii", "strict")
            except UnicodeError:
                raise BodyError("unsupported multipart content type encoding") from None
            media, _params = _parameters(part.content_type)
            if not re.fullmatch(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+", media) or media.startswith("multipart/"):
                raise BodyError("unsupported multipart part type")
        total_bytes += len(part.content)
        if part.filename is not None:
            file_bytes += len(part.content)
    if file_bytes > config.MAX_MULTIPART_FILE_BYTES or total_bytes > config.MAX_HTTP_REQUEST_BYTES:
        raise BodyError("multipart body size limit exceeded")


def parse_multipart(body: bytes, content_type: str) -> list[MultipartPart]:
    """Parse bounded form-data and preserve ordered part bytes, never file paths."""
    if not isinstance(body, bytes) or len(body) > config.MAX_HTTP_REQUEST_BYTES:
        raise BodyError("multipart body size limit exceeded")
    media, params = _parameters(content_type)
    boundary = params.get("boundary", "")
    if media != "multipart/form-data" or set(params) != {"boundary"}:
        raise BodyError("multipart boundary required")
    if not _BOUNDARY_RE.fullmatch(boundary) or boundary.endswith(" "):
        raise BodyError("invalid multipart boundary")
    delimiter = b"--" + boundary.encode("ascii")
    if not body.startswith(delimiter + b"\r\n"):
        raise BodyError("invalid multipart opening boundary")
    separator = re.compile(b"\r\n" + re.escape(delimiter) + b"(?:\r\n|--(?=\r\n|$))")
    position = len(delimiter) + 2
    parts: list[MultipartPart] = []
    while True:
        match = separator.search(body, position)
        if match is None:
            raise BodyError("invalid multipart closing boundary")
        block = body[position:match.start()]
        if b"\r\n\r\n" not in block:
            raise BodyError("invalid multipart part headers")
        header_bytes, content = block.split(b"\r\n\r\n", 1)
        lines = header_bytes.split(b"\r\n")
        if len(lines) > config.MAX_HTTP_HEADERS:
            raise BodyError("multipart header limit exceeded")
        headers: dict[str, str] = {}
        for line in lines:
            if len(line) > config.MAX_HTTP_HEADER_LINE_BYTES or b":" not in line:
                raise BodyError("invalid multipart part header")
            raw_name, raw_value = line.split(b":", 1)
            try:
                name = raw_name.decode("ascii").casefold()
                value = raw_value.decode("utf-8", "strict").strip(" ")
            except UnicodeError:
                raise BodyError("invalid multipart header encoding") from None
            if not _TOKEN_RE.fullmatch(name) or name in headers or _CONTROL_RE.search(value):
                raise BodyError("ambiguous multipart part header")
            if name not in {"content-disposition", "content-type"}:
                raise BodyError("unsupported multipart part header")
            headers[name] = value
        disposition, fields = _parameters(headers.get("content-disposition", ""))
        if disposition != "form-data" or "name" not in fields or set(fields) - {"name", "filename"}:
            raise BodyError("invalid multipart content disposition")
        parts.append(MultipartPart(fields["name"], content, fields.get("filename"), headers.get("content-type")))
        if len(parts) > config.MAX_MULTIPART_PARTS:
            raise BodyError("multipart part limit exceeded")
        if match.group().endswith(b"--"):
            if body[match.end():] not in (b"", b"\r\n"):
                raise BodyError("unexpected multipart trailing data")
            break
        position = match.end()
    validate_multipart_parts(parts)
    return parts
