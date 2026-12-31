"""Bounded, offline import of one HTTP/1.x request, never a socket replay."""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections import Counter
from email.message import Message
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import config
from core.body import BodyError, parse_json_body, parse_multipart
from core.redaction import collect_body_secrets, collect_sensitive_values, scrub, sensitive_key
from core.target import FORBIDDEN_INJECTION_HEADERS, RequestTemplate, TargetError, parse_point, validate_headers

_TOKEN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_BAD_PERCENT = re.compile(r"%(?![A-Fa-f0-9]{2})")
_MAX_CANDIDATES = 128
_MAX_PREVIEW_NODES = 4096


def decode_request_base64(value: str) -> bytes:
    """Decode only canonical, padded base64 within the decoded request limit."""
    if not isinstance(value, str) or not value or len(value) > config.MAX_REQUEST_BASE64_CHARS:
        raise TargetError("invalid or oversized request base64")
    try:
        encoded = value.encode("ascii")
        decoded = base64.b64decode(encoded, validate=True)
    except (UnicodeError, binascii.Error, ValueError):
        raise TargetError("invalid request base64") from None
    if not decoded or len(decoded) > config.MAX_HTTP_REQUEST_BYTES or base64.b64encode(decoded) != encoded:
        raise TargetError("invalid or oversized request base64")
    return decoded


def _split_message(raw: bytes) -> tuple[str, dict[str, str], bytes]:
    if not isinstance(raw, bytes) or not raw or len(raw) > config.MAX_HTTP_REQUEST_BYTES:
        raise TargetError("invalid or oversized HTTP request")
    crlf, lf = raw.find(b"\r\n\r\n"), raw.find(b"\n\n")
    if crlf >= 0 and (lf < 0 or crlf < lf):
        head, body, newline = raw[:crlf], raw[crlf + 4:], b"\r\n"
        if b"\r" in head.replace(newline, b"") or b"\n" in head.replace(newline, b""):
            raise TargetError("inconsistent HTTP header line endings")
    elif lf >= 0:
        head, body, newline = raw[:lf], raw[lf + 2:], b"\n"
        if b"\r" in head:
            raise TargetError("inconsistent HTTP header line endings")
    else:
        raise TargetError("incomplete HTTP request headers")
    lines = head.split(newline)
    if len(lines) - 1 > config.MAX_HTTP_HEADERS or any(len(line) > config.MAX_HTTP_HEADER_LINE_BYTES for line in lines):
        raise TargetError("HTTP header limit exceeded")
    try:
        start = lines[0].decode("ascii")
    except UnicodeError:
        raise TargetError("invalid HTTP request line") from None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line or line.startswith((b" ", b"\t")) or b":" not in line:
            raise TargetError("invalid HTTP header structure")
        name_bytes, value_bytes = line.split(b":", 1)
        try:
            name = name_bytes.decode("ascii")
            value = value_bytes.decode("latin1")
        except UnicodeError:
            raise TargetError("invalid HTTP header syntax") from None
        lower = name.lower()
        if not _TOKEN.fullmatch(name) or _CONTROL.search(value) or lower in headers:
            raise TargetError("invalid or duplicate HTTP header")
        headers[lower] = value.strip(" ")
    return start, headers, body


def _authority(authority: str, scheme: str) -> tuple[str, int]:
    """Validate an authority without resolving a hostname or touching a socket."""
    if not authority or any(char in authority for char in "/\\?#@%") or _CONTROL.search(authority) or any(char.isspace() for char in authority):
        raise TargetError("invalid HTTP target authority")
    try:
        parsed = urlsplit("//" + authority)
        host, port = parsed.hostname, parsed.port
        if not host or parsed.path or parsed.query or parsed.fragment or parsed.username is not None or authority.endswith(":"):
            raise ValueError
        if ":" in host:
            if not authority.startswith("["):
                raise ValueError
            ipaddress.IPv6Address(host)
        elif not re.fullmatch(r"[A-Za-z0-9_.-]+", host):
            raise ValueError
        if port is not None and not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise TargetError("invalid HTTP target authority") from None
    return host.lower(), port if port is not None else (443 if scheme == "https" else 80)


def _request_url(target: str, host: str | None, scheme: str | None) -> str:
    if scheme is not None and scheme not in ("http", "https"):
        raise TargetError("request scheme must be http or https")
    if not target or "\\" in target or "#" in target or _CONTROL.search(target) or _BAD_PERCENT.search(target):
        raise TargetError("invalid HTTP request target")
    try:
        parsed = urlsplit(target)
    except ValueError:
        raise TargetError("invalid HTTP request target") from None
    if parsed.scheme:
        selected_scheme = parsed.scheme.lower()
        if selected_scheme not in ("http", "https") or not parsed.netloc or (scheme is not None and scheme != selected_scheme):
            raise TargetError("invalid or conflicting request scheme")
        target_authority = _authority(parsed.netloc, selected_scheme)
        if host is not None and _authority(host, selected_scheme) != target_authority:
            raise TargetError("Host conflicts with absolute request target")
        return urlunsplit((selected_scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    if not target.startswith("/") or target.startswith("//") or parsed.netloc:
        raise TargetError("unsupported HTTP request target form")
    if scheme is None:
        raise TargetError("origin-form request requires an explicit scheme")
    if host is None:
        raise TargetError("origin-form request requires Host")
    _authority(host, scheme)
    return urlunsplit((scheme, host, parsed.path, parsed.query, ""))


def _content_type(value: str | None, body: bytes) -> tuple[str, str]:
    if value is None:
        if body:
            raise TargetError("POST body requires a supported Content-Type")
        return "form", ""
    media = value.split(";", 1)[0].strip().lower()
    content_type = {"application/x-www-form-urlencoded": "form", "application/json": "json", "multipart/form-data": "multipart"}.get(media)
    if content_type is None:
        raise TargetError("unsupported imported POST body type")
    message = Message()
    message["Content-Type"] = value
    params = message.get_params(header="content-type", failobj=[])[1:]
    names: set[str] = set()
    for name, parameter in params:
        name = name.lower()
        if name in names or not isinstance(parameter, str):
            raise TargetError("ambiguous imported Content-Type")
        names.add(name)
        if name == "charset":
            if parameter.lower() not in ("utf-8", "utf8"):
                raise TargetError("unsupported imported body charset")
        elif name != "boundary" or content_type != "multipart":
            raise TargetError("unsupported imported Content-Type parameter")
    return content_type, value


def _form_body(body: bytes) -> dict[str, str]:
    try:
        text = body.decode("utf-8")
        if _BAD_PERCENT.search(text):
            raise ValueError
        pairs = parse_qsl(text, keep_blank_values=True, encoding="utf-8", errors="strict", max_num_fields=config.MAX_HTTP_REQUEST_BYTES)
        if len({name for name, _ in pairs}) != len(pairs):
            raise ValueError
        if any(not name or _CONTROL.search(name) for name, _ in pairs):
            raise ValueError
        return dict(pairs)
    except (UnicodeError, ValueError):
        raise TargetError("invalid imported form body") from None


def parse_http_request(raw: bytes, *, scheme: str | None = None, include_credentials: bool = False) -> RequestTemplate:
    """Parse one bounded request into a canonical template; perform no I/O."""
    if not isinstance(include_credentials, bool):
        raise TargetError("include_credentials must be a boolean")
    start, headers, body = _split_message(raw)
    match = re.fullmatch(r"(GET|POST) ([!-~]+) HTTP/1\.[01]", start)
    if match is None:
        raise TargetError("only GET/POST HTTP/1.0 or HTTP/1.1 requests are supported")
    method, target = match.groups()
    url = _request_url(target, headers.get("host"), scheme)
    if "transfer-encoding" in headers or "content-encoding" in headers:
        raise TargetError("imported transfer or content encoding is unsupported")
    length = headers.get("content-length")
    if length is not None:
        if not re.fullmatch(r"[0-9]+", length) or len(length) > 10 or int(length) != len(body):
            raise TargetError("invalid imported Content-Length")
    elif body:
        raise TargetError("imported body requires Content-Length")
    if method == "GET" and body:
        raise TargetError("GET request bodies are unsupported")

    sensitive_values = collect_sensitive_values(url, headers)
    excluded = set(FORBIDDEN_INJECTION_HEADERS)
    connection = headers.get("connection")
    if connection:
        names = [name.strip().lower() for name in connection.split(",")]
        if any(not _TOKEN.fullmatch(name) for name in names):
            raise TargetError("invalid imported Connection header")
        excluded.update(names)
    kept = {
        name.title(): value for name, value in headers.items()
        if name not in excluded and name != "proxy-authorization"
        and (include_credentials or not sensitive_key(name))
    }
    try:
        validate_headers(kept, imported=True, include_credentials=include_credentials)
        options: dict = {"url": url, "method": method, "headers": kept, "imported": True,
                         "include_request_credentials": include_credentials}
        if method == "POST":
            content_type, original_type = _content_type(headers.get("content-type"), body)
            options["content_type"] = content_type
            if content_type == "json":
                options["json_body"] = parse_json_body(body.decode("utf-8"))
                body_secrets = collect_body_secrets(options["json_body"])
            elif content_type == "multipart":
                options["multipart_parts"] = parse_multipart(body, original_type)
                body_secrets = collect_body_secrets(options["multipart_parts"])
            else:
                options["data"] = _form_body(body)
                body_secrets = collect_body_secrets(options["data"])
            sensitive_values = tuple(dict.fromkeys((*sensitive_values, *body_secrets)))
        options["sensitive_values"] = sensitive_values
        template = RequestTemplate(**options)
        template.validate()
        return template
    except (BodyError, UnicodeError, TargetError, ValueError, RecursionError):
        raise TargetError("invalid or unsupported imported request body or headers") from None


def preview_template(template: RequestTemplate) -> dict:
    """Return bounded structure only: never values, filenames, or attachment bytes."""
    points: list[str] = []
    warnings: list[str] = []
    nodes = 0

    def add(label: str) -> bool:
        if len(points) >= _MAX_CANDIDATES:
            if not warnings:
                warnings.append("Candidate list truncated; select explicit points for scanning.")
            return False
        _, _, label_name = label.partition(":")
        if scrub(label_name, sensitive_values=template.sensitive_values) != label_name:
            return True
        try:
            point = parse_point(label)
            if point.location + ":" + point.name != label:
                return True
            template.validate_point(point)
        except (TargetError, ValueError, UnicodeError):
            return True
        if label not in points:
            points.append(label)
        return True

    try:
        if not isinstance(template.url, str) or not template.url or _CONTROL.search(template.url) or any(char.isspace() for char in template.url) or "\\" in template.url:
            raise ValueError
        parsed = urlsplit(template.url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError
        _authority(parsed.netloc, parsed.scheme)
        pairs = parse_qsl(parsed.query, keep_blank_values=True, max_num_fields=config.MAX_HTTP_REQUEST_BYTES)
    except (ValueError, TypeError, UnicodeError):
        raise TargetError("invalid request URL for preview") from None
    counts = Counter(name for name, _ in pairs)
    for name, _ in pairs:
        if counts[name] == 1 or config.DUPLICATE_PARAM_POLICY != "reject":
            if not add("query:" + name):
                break
    if template.method == "POST":
        if template.content_type == "json":
            def walk(node, path: str = "", depth: int = 0):
                nonlocal nodes
                nodes += 1
                if nodes > _MAX_PREVIEW_NODES or depth > config.MAX_JSON_DEPTH or len(points) >= _MAX_CANDIDATES:
                    if not warnings:
                        warnings.append("Candidate list truncated; select explicit points for scanning.")
                    return
                if isinstance(node, dict):
                    for name, value in node.items():
                        pointer = path + "/" + str(name).replace("~", "~0").replace("/", "~1")
                        if not path and not isinstance(value, (dict, list)):
                            nodes += 1
                            if nodes <= _MAX_PREVIEW_NODES:
                                add("json:" + str(name))
                        else:
                            walk(value, pointer, depth + 1)
                        if nodes > _MAX_PREVIEW_NODES or len(points) >= _MAX_CANDIDATES:
                            break
                elif isinstance(node, list):
                    for index, value in enumerate(node):
                        walk(value, path + "/" + str(index), depth + 1)
                        if nodes > _MAX_PREVIEW_NODES or len(points) >= _MAX_CANDIDATES:
                            break
                else:
                    add("jsonptr:" + path)
            walk(template.json_body)
        elif template.content_type == "multipart":
            text_counts = Counter(part.name for part in template.multipart_parts if part.filename is None)
            for part in template.multipart_parts:
                if part.filename is None and text_counts[part.name] == 1:
                    try:
                        part.content.decode("utf-8")
                    except UnicodeError:
                        continue
                    if not add("multipart:" + part.name):
                        break
        else:
            for name in template.data:
                if not add("form:" + name):
                    break
    for name in template.headers:
        if not add("header:" + name):
            break
    raw_path = parsed.path[1:] if parsed.path.startswith("/") else parsed.path
    if raw_path.endswith("/"):
        raw_path = raw_path[:-1]
    path_segments = raw_path.split("/") if raw_path else []
    for index, segment in enumerate(path_segments):
        if segment:
            if not add(f"path:{index}"):
                break
    if template.include_request_credentials:
        cookie_header = next(
            (val for hname, val in template.headers.items() if hname.casefold() == "cookie"),
            None,
        )
        if cookie_header:
            for chunk in cookie_header.split(";"):
                item = chunk.strip()
                if not item or "=" not in item:
                    continue
                cookie_name, _cookie_value = item.split("=", 1)
                cookie_name = cookie_name.strip()
                if cookie_name:
                    if not add("cookie:" + cookie_name):
                        break
    parts = template.multipart_parts if template.content_type == "multipart" else []
    files = [part for part in parts if part.filename is not None]
    result = {
        "method": template.method,
        "url": scrub(urlunsplit((parsed.scheme, parsed.netloc.rsplit("@", 1)[-1], parsed.path, "", "")), sensitive_values=template.sensitive_values),
        "content_type": template.content_type if template.method == "POST" else "",
        "points": points,
        "parts_count": len(parts), "files_count": len(files),
        "files_bytes": sum(len(part.content) for part in files),
        "credentials_included": bool(template.include_request_credentials),
    }
    if warnings:
        result["warnings"] = warnings
    return result
