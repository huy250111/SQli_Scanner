"""Canonical request templates and explicitly selected injection locations."""
from __future__ import annotations

import copy
import html
import re
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import config
from core import parser
from core.body import BodyError, MultipartPart, parse_json_body, validate_multipart_parts
from core.requester import Requester
from core.redaction import sensitive_key

_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_INPUT_VALUE_RE = re.compile(
    r"""\bvalue\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE
)
FORBIDDEN_INJECTION_HEADERS = frozenset({
    "host", "content-length", "content-type", "transfer-encoding", "content-encoding",
    "connection", "keep-alive", "proxy-connection", "te", "trailer", "upgrade",
    "http2-settings", "expect", "forwarded", "x-forwarded-host", "x-forwarded-port",
    "x-forwarded-proto", "x-original-url", "x-rewrite-url", "proxy-authorization",
})
CREDENTIAL_HEADERS = frozenset({
    *(str(name).casefold() for name in config.REDACT_HEADERS),
    "proxy-authorization", "x-auth-token", "api-key",
})


class TargetError(ValueError):
    """Invalid request configuration, diagnosed without echoing input values."""


def validate_headers(headers: dict[str, str], *, imported: bool = False,
                     include_credentials: bool = False) -> None:
    if not isinstance(headers, dict) or len(headers) > config.MAX_HTTP_HEADERS:
        raise TargetError("HTTP header limit exceeded")
    seen: set[str] = set()
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
            raise TargetError("invalid HTTP header name")
        lower = name.casefold()
        if lower in seen:
            raise TargetError("duplicate HTTP header name")
        seen.add(lower)
        if not isinstance(value, str) or _CONTROL_RE.search(value):
            raise TargetError("invalid HTTP header value")
        try:
            encoded = value.encode("latin-1", "strict")
        except UnicodeError:
            raise TargetError("unsupported HTTP header encoding") from None
        if value.startswith(" ") or len(name) + 2 + len(encoded) > config.MAX_HTTP_HEADER_LINE_BYTES:
            raise TargetError("invalid HTTP header value or line limit exceeded")
        if lower == "proxy-authorization":
            raise TargetError("proxy credentials are not supported")
        if imported and not include_credentials and sensitive_key(name):
            raise TargetError("imported credentials require explicit opt-in")


def _forbidden_headers(headers: dict[str, str]) -> set[str]:
    result = set(FORBIDDEN_INJECTION_HEADERS)
    for name, value in headers.items():
        if name.casefold() == "connection":
            result.update(item.strip().casefold() for item in value.split(",") if item.strip())
    return result


def _pointer_tokens(name: str) -> tuple[str, ...]:
    if not name.startswith("/") or re.search(r"~(?![01])", name):
        raise TargetError("invalid JSON pointer")
    return tuple(token.replace("~1", "/").replace("~0", "~") for token in name[1:].split("/"))


def _parse_path_index(name: str) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]*", name) or len(name) > 6:
        raise TargetError("invalid path segment index")
    return int(name)


def _split_path_segments(url: str) -> tuple[list[str], bool]:
    parsed = urlsplit(url)
    raw = parsed.path[1:] if parsed.path.startswith("/") else parsed.path
    trailing = raw.endswith("/") and bool(raw)
    trimmed = raw[:-1] if trailing else raw
    segments = trimmed.split("/") if trimmed else []
    return segments, trailing


def _cookie_header_key(headers: dict[str, str]) -> str | None:
    return next((name for name in headers if name.casefold() == "cookie"), None)


def _parse_cookie_pairs(raw: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for chunk in raw.split(";"):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        if k:
            pairs.append((k, v.strip()))
    return pairs


def _resolve_json(body: dict | list, tokens: tuple[str, ...]):
    node: Any = body
    parent: Any = None
    key: Any = None
    for token in tokens:
        parent = node
        if isinstance(node, dict):
            if token not in node:
                raise TargetError("JSON pointer path does not exist")
            key = token
        elif isinstance(node, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token):
                raise TargetError("invalid JSON array index")
            # Avoid huge integer conversion and Python-version-specific limits.
            if len(token) > len(str(len(node))):
                raise TargetError("JSON array index out of range")
            key = int(token)
            if key >= len(node):
                raise TargetError("JSON array index out of range")
        else:
            raise TargetError("JSON pointer cannot traverse a scalar")
        node = node[key]
    if isinstance(node, (dict, list)):
        raise TargetError("JSON injection requires a scalar leaf")
    return parent, key, node


@dataclass(frozen=True)
class InjectionPoint:
    location: str
    name: str

    @property
    def label(self) -> str:
        return self.name if self.location == "query" else f"{self.location}:{self.name}"


@dataclass
class BuiltRequest:
    method: str
    url: str
    data: dict[str, str] | None = None
    json_body: dict[str, Any] | list[Any] | None = None
    headers: dict[str, str] | None = None
    files: list[tuple[str, tuple]] | None = None
    _refresh_template: RequestTemplate | None = field(default=None, repr=False, compare=False)
    _refresh_point: InjectionPoint | None = field(default=None, repr=False, compare=False)
    _refresh_value: str | None = field(default=None, repr=False, compare=False)


def parse_point(spec: str, default_location: str = "query") -> InjectionPoint:
    raw = str(spec or "").strip()
    if not raw:
        raise TargetError("empty injection point")
    location = default_location
    name = raw
    if ":" in raw:
        prefix, rest = raw.split(":", 1)
        if prefix in (*config.INJECTION_LOCATIONS, "cookie"):
            if prefix not in config.INJECTION_LOCATIONS:
                raise TargetError("unsupported injection location")
            location, name = prefix, rest.strip()
    if location not in config.INJECTION_LOCATIONS:
        raise TargetError("unsupported injection location")
    if not name or _CONTROL_RE.search(name):
        raise TargetError("invalid injection point name")
    if location == "header" and not _HEADER_NAME_RE.fullmatch(name):
        raise TargetError("invalid HTTP header name")
    if location == "cookie" and not _HEADER_NAME_RE.fullmatch(name):
        raise TargetError("invalid cookie name")
    if location == "path":
        _parse_path_index(name)
    if location == "jsonptr":
        _pointer_tokens(name)
    return InjectionPoint(location=location, name=name)


@dataclass
class RequestTemplate:
    url: str
    method: str = "GET"
    content_type: str = "form"
    data: dict[str, str] = field(default_factory=dict)
    json_body: dict[str, Any] | list[Any] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    csrf_field: str | None = None
    csrf_rotate: bool = False
    multipart_parts: list[MultipartPart] = field(default_factory=list)
    imported: bool = False
    include_request_credentials: bool = False
    sensitive_values: tuple[str, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        self.method = self.method.upper()
        self.content_type = (self.content_type or "form").lower()
        cookie_key = _cookie_header_key(self.headers) if isinstance(self.headers, dict) else None
        if cookie_key is not None and isinstance(self.headers.get(cookie_key), str):
            cookie_vals = [v for _, v in _parse_cookie_pairs(self.headers[cookie_key]) if v]
            if cookie_vals:
                self.sensitive_values = tuple(dict.fromkeys((*self.sensitive_values, *cookie_vals)))

    def validate(self) -> None:
        if self.method not in config.ALLOWED_METHODS:
            raise TargetError("method not in ALLOWED_METHODS")
        if self.content_type not in config.POST_CONTENT_TYPES:
            raise TargetError("invalid content_type")
        validate_headers(self.headers, imported=self.imported,
                         include_credentials=self.include_request_credentials)
        if not isinstance(self.data, dict):
            raise TargetError("form body must be an object")
        for name in self.title_values():
            if not isinstance(name, str) or _CONTROL_RE.search(name):
                raise TargetError("invalid body field name")
        try:
            if self.content_type == "json":
                parse_json_body(self.json_body)
            elif self.content_type == "multipart":
                validate_multipart_parts(self.multipart_parts)
        except BodyError as exc:
            raise TargetError(str(exc)) from None
        if self.csrf_field:
            if not isinstance(self.csrf_field, str) or not _HEADER_NAME_RE.fullmatch(self.csrf_field):
                raise TargetError("invalid csrf_field")
            if self.content_type == "json" and not isinstance(self.json_body, dict):
                raise TargetError("CSRF does not support a JSON root array")
            if self.content_type == "multipart":
                self._multipart_index(self.csrf_field)

    def title_values(self) -> list[str]:
        json_names = list(self.json_body) if isinstance(self.json_body, dict) else []
        return [*self.data.keys(), *json_names]

    def _json_tokens(self, point: InjectionPoint) -> tuple[str, ...]:
        if point.location == "json":
            if not isinstance(self.json_body, dict):
                raise TargetError("legacy JSON points require a root object")
            return (point.name,)
        return _pointer_tokens(point.name)

    def _multipart_index(self, name: str) -> int:
        matches = [index for index, part in enumerate(self.multipart_parts)
                   if part.name == name and part.filename is None]
        if len(matches) != 1:
            raise TargetError("multipart point requires one unique text field")
        index = matches[0]
        try:
            self.multipart_parts[index].content.decode("utf-8", "strict")
        except UnicodeError:
            raise TargetError("selected multipart text requires UTF-8") from None
        return index

    def _csrf_conflict(self, point: InjectionPoint) -> bool:
        if not self.csrf_field:
            return False
        if self.content_type == "json" and point.location in ("json", "jsonptr"):
            tokens = self._json_tokens(point)
            return len(tokens) == 1 and tokens[0].casefold() == self.csrf_field.casefold()
        return (point.location == self.content_type
                and point.name.casefold() == self.csrf_field.casefold())

    def validate_point(self, point: InjectionPoint) -> None:
        if point.location not in config.INJECTION_LOCATIONS:
            raise TargetError("unsupported injection location")
        if not point.name or _CONTROL_RE.search(point.name):
            raise TargetError("invalid injection point name")
        if point.location in ("form", "json", "jsonptr", "multipart"):
            if self.method != "POST":
                raise TargetError("body injection requires --method POST")
            required = "json" if point.location == "jsonptr" else point.location
            if required != self.content_type:
                raise TargetError("body injection requires matching content_type")
            if point.location in ("json", "jsonptr"):
                tokens = self._json_tokens(point)
                # Keep the existing literal JSON seeding behavior only.
                if point.location == "json" and point.name not in self.json_body:
                    pass
                else:
                    _resolve_json(self.json_body, tokens)
            elif point.location == "multipart":
                self._multipart_index(point.name)
        if point.location == "header":
            if not _HEADER_NAME_RE.fullmatch(point.name):
                raise TargetError("invalid HTTP header name")
            lower = point.name.casefold()
            if lower in _forbidden_headers(self.headers):
                raise TargetError("routing or framing headers cannot be injection points")
            if self.imported and not self.include_request_credentials and sensitive_key(point.name):
                raise TargetError("imported credentials require explicit opt-in")
        if point.location == "cookie":
            if not _HEADER_NAME_RE.fullmatch(point.name):
                raise TargetError("invalid cookie name")
            if self.imported and not self.include_request_credentials:
                raise TargetError("imported credentials require explicit opt-in")
        if point.location == "path":
            idx = _parse_path_index(point.name)
            segments, _ = _split_path_segments(self.url)
            if idx >= len(segments):
                raise TargetError("path segment index out of range")
        if self._csrf_conflict(point):
            raise TargetError("csrf_field cannot also be the injection point")

    def seed_points(self, points: list[InjectionPoint]) -> None:
        """Only legacy form/literal JSON can create missing scalar seed values."""
        for point in points:
            self.validate_point(point)
        for point in points:
            if point.location == "form":
                self.data.setdefault(point.name, "1")
            elif point.location == "json":
                self.json_body.setdefault(point.name, "1")

    def original_value(self, point: InjectionPoint) -> str:
        self.validate_point(point)
        if point.location == "query":
            return parser.get_param(self.url, point.name) or ""
        if point.location == "form":
            return str(self.data.get(point.name, ""))
        if point.location in ("json", "jsonptr"):
            if point.location == "json" and point.name not in self.json_body:
                return ""
            return str(_resolve_json(self.json_body, self._json_tokens(point))[2])
        if point.location == "multipart":
            return self.multipart_parts[self._multipart_index(point.name)].content.decode("utf-8")
        if point.location == "cookie":
            key = _cookie_header_key(self.headers)
            if key is None:
                return ""
            for name, val in _parse_cookie_pairs(self.headers[key]):
                if name == point.name:
                    return val
            return ""
        if point.location == "path":
            idx = _parse_path_index(point.name)
            segments, _ = _split_path_segments(self.url)
            return segments[idx]
        return next((value for name, value in self.headers.items()
                     if name.casefold() == point.name.casefold()), "")

    def build(self, point: InjectionPoint | None = None, value: str | None = None) -> BuiltRequest:
        self.validate()
        if point is not None:
            self.validate_point(point)
        url = self.url
        data = None
        json_body = None
        files = None
        forbidden = _forbidden_headers(self.headers)
        headers = {name: val for name, val in self.headers.items() if name.casefold() not in forbidden}
        if self.method == "POST":
            if self.content_type == "form":
                data = dict(self.data)
            elif self.content_type == "json":
                json_body = copy.deepcopy(self.json_body)
            else:
                files = []
                for part in self.multipart_parts:
                    payload = (part.filename, part.content, part.content_type) if part.content_type else (part.filename, part.content)
                    files.append((part.name, payload))
        if point is not None:
            value = "1" if value is None else str(value)
            try:
                value.encode("utf-8", "strict")
            except UnicodeError:
                raise TargetError("invalid injection payload encoding") from None
            if point.location == "query":
                url = parser.set_param(url, point.name, value, [point.name])
            elif point.location == "form":
                data[point.name] = value
            elif point.location in ("json", "jsonptr"):
                if point.location == "json":
                    json_body[point.name] = value
                else:
                    parent, key, _original = _resolve_json(json_body, self._json_tokens(point))
                    parent[key] = value
            elif point.location == "multipart":
                index = self._multipart_index(point.name)
                part = self.multipart_parts[index]
                try:
                    encoded = value.encode("utf-8", "strict")
                except UnicodeError:
                    raise TargetError("invalid multipart text encoding") from None
                payload = (None, encoded, part.content_type) if part.content_type else (None, encoded)
                files[index] = (part.name, payload)
            elif point.location == "header":
                name = next((key for key in headers if key.casefold() == point.name.casefold()), point.name)
                headers[name] = value
            elif point.location == "cookie":
                if _CONTROL_RE.search(value) or ";" in value:
                    raise TargetError("invalid cookie value")
                header_key = _cookie_header_key(headers) or "Cookie"
                existing = headers.get(header_key, "")
                pairs = _parse_cookie_pairs(existing) if existing else []
                replaced = False
                new_pairs: list[tuple[str, str]] = []
                for k, v in pairs:
                    if k == point.name and not replaced:
                        if v and v not in self.sensitive_values:
                            self.sensitive_values = (*self.sensitive_values, v)
                        new_pairs.append((k, value))
                        replaced = True
                    else:
                        new_pairs.append((k, v))
                if not replaced:
                    new_pairs.append((point.name, value))
                headers[header_key] = "; ".join(f"{k}={v}" for k, v in new_pairs)
            elif point.location == "path":
                idx = _parse_path_index(point.name)
                parsed = urlsplit(url)
                segments, trailing = _split_path_segments(url)
                if idx >= len(segments):
                    raise TargetError("path segment index out of range")
                segments[idx] = quote(value, safe="")
                new_path = "/" + "/".join(segments) + ("/" if trailing and segments else "")
                url = urlunsplit((parsed.scheme, parsed.netloc, new_path, parsed.query, parsed.fragment))
        validate_headers(headers, imported=self.imported,
                         include_credentials=self.include_request_credentials)
        refresh_tpl = self if (self.csrf_rotate and self.csrf_field and self.method == "POST") else None
        return BuiltRequest(
            self.method,
            url,
            data=data,
            json_body=json_body,
            headers=headers or None,
            files=files,
            _refresh_template=refresh_tpl,
            _refresh_point=point if refresh_tpl is not None else None,
            _refresh_value=value if refresh_tpl is not None else None,
        )

    def fetch_csrf_token(self, requester: Requester) -> bool:
        """Refresh only the configured existing CSRF mechanism, never a file part."""
        if not self.csrf_field or self.method != "POST":
            return False
        self.validate()
        resp = requester.get(self.url)
        if not resp.ok or not resp.body:
            return False
        for tag in _INPUT_TAG_RE.findall(resp.body):
            name_match = re.search(
                r"""\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", tag, re.IGNORECASE)
            if not name_match:
                continue
            tag_name = next((group for group in name_match.groups() if group), "")
            if tag_name.casefold() != self.csrf_field.casefold():
                continue
            value_match = _INPUT_VALUE_RE.search(tag)
            if not value_match:
                continue
            token = html.unescape(next((group for group in value_match.groups() if group is not None), ""))
            if self.content_type == "json":
                self.json_body[self.csrf_field] = token
            elif self.content_type == "multipart":
                index = self._multipart_index(self.csrf_field)
                self.multipart_parts[index] = replace(self.multipart_parts[index], content=token.encode("utf-8"))
            else:
                self.data[self.csrf_field] = token
            return True
        return False


def normalize_points(raw_params: list[str] | str, default_location: str = "query") -> list[InjectionPoint]:
    raw_list = raw_params.split(",") if isinstance(raw_params, str) else list(raw_params)
    points: list[InjectionPoint] = []
    seen: set[tuple[str, str]] = set()
    for item in raw_list:
        text = str(item).strip()
        if not text:
            continue
        point = parse_point(text, default_location)
        key = (point.location, point.name.casefold() if point.location == "header" else point.name)
        if key in seen:
            raise TargetError("duplicate injection point")
        seen.add(key)
        points.append(point)
    if not points:
        raise TargetError("no parameters in allowlist")
    return points


def validate_template_for_points(url: str, points: list[InjectionPoint], template: RequestTemplate) -> None:
    template.validate()
    query_names = [point.name for point in points if point.location == "query"]
    if query_names:
        _, pairs = parser.split_params(url)
        parser.validate_allowlist(pairs, query_names)
    seen: set[tuple] = set()
    for point in points:
        template.validate_point(point)
        if point.location in ("json", "jsonptr"):
            identity = ("json", *template._json_tokens(point))
        else:
            identity = (point.location, point.name.casefold() if point.location == "header" else point.name)
        if identity in seen:
            raise TargetError("duplicate or aliased injection point")
        seen.add(identity)


def send_built(requester: Requester, built: BuiltRequest, *, retry: bool = True,
               delay: float | None = None):
    """Use the same sender; omit the new files kwarg for legacy mock compatibility."""
    if (
        built._refresh_template is not None
        and built._refresh_template.csrf_rotate
        and built._refresh_template.csrf_field
        and built.method == "POST"
    ):
        built._refresh_template.fetch_csrf_token(requester)
        built = built._refresh_template.build(built._refresh_point, built._refresh_value)
    if built.method == "GET" and built.data is None and built.json_body is None and built.files is None:
        return requester.get(built.url, headers=built.headers, retry=retry, delay=delay)
    kwargs = {"headers": built.headers, "data": built.data, "json_body": built.json_body,
              "retry": retry, "delay": delay}
    if built.files is not None:
        kwargs["files"] = built.files
    return requester.request(built.method, built.url, **kwargs)
