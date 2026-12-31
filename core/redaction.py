"""Bounded, non-mutating output scrubbing for known request credentials.

This is not a general data-loss prevention classifier. Never use it to justify
persisting full request bodies or attachments.
"""
from __future__ import annotations

import html
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

import config

REDACTED = "***REDACTED***"
_SENSITIVE_NAMES = frozenset({
    "authorization", "proxyauthorization", "cookie", "setcookie", "xapikey",
    "apikey", "xauthtoken", "accesstoken", "refreshtoken", "idtoken", "token",
    "password", "passwd", "pwd", "secret", "clientsecret", "session",
    "auth", "authtoken", "authentication", "jwt", "xsessiontoken",
    "sessionid", "phpsessid", "csrf", "csrftoken", "xcsrftoken", "usertoken",
})
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_HEADER_LINE_RE = re.compile(r"(?m)^(\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:)[^\r\n]*")


def sensitive_key(name: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(name).casefold())
    configured = {re.sub(r"[^a-z0-9]", "", str(n).casefold()) for n in config.REDACT_HEADERS}
    return normalized in _SENSITIVE_NAMES or normalized in configured


def collect_sensitive_values(url: str, headers: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """Collect only credential values, never ordinary request parameter values."""
    values: list[str] = []
    try:
        parsed = urlsplit(url)
        values.extend(v for k, v in parse_qsl(parsed.query, keep_blank_values=True) if sensitive_key(k) and v)
        if parsed.username:
            values.append(parsed.username)
        if parsed.password:
            values.append(parsed.password)
    except ValueError:
        pass
    for name, raw in (headers or {}).items():
        if not sensitive_key(name):
            continue
        value = str(raw)
        if value:
            values.append(value)
        if str(name).casefold() in ("cookie", "set-cookie"):
            for item in value.split(";"):
                if "=" in item:
                    _, leaf = item.split("=", 1)
                    if leaf.strip():
                        values.append(leaf.strip())
        elif value.casefold().startswith(("bearer ", "basic ")):
            token = value.split(" ", 1)[1].strip()
            if token:
                values.append(token)
    return tuple(dict.fromkeys(values))


def collect_body_secrets(value: Any) -> tuple[str, ...]:
    """Find scalar credentials under named form/JSON fields, never attachment bytes."""
    values: list[str] = []
    def walk(node: Any, depth: int = 0) -> None:
        if depth > 32:
            return
        if isinstance(node, Mapping):
            for key, child in node.items():
                if sensitive_key(key) and isinstance(child, (str, int, float)) and not isinstance(child, bool):
                    if str(child):
                        values.append(str(child))
                else:
                    walk(child, depth + 1)
        elif isinstance(node, (list, tuple)):
            for child in node:
                if getattr(child, "filename", object()) is None and sensitive_key(getattr(child, "name", "")):
                    try:
                        content = child.content.decode("utf-8")
                    except (AttributeError, UnicodeError):
                        continue
                    if content:
                        values.append(content)
                else:
                    walk(child, depth + 1)
    walk(value)
    return tuple(dict.fromkeys(values))


def _scrub_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        query = urlencode([(k, REDACTED if sensitive_key(k) else v) for k, v in pairs])
        if netloc != parsed.netloc or any(sensitive_key(k) for k, _ in pairs):
            return urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))
    except ValueError:
        return "[invalid URL]"
    return url


def scrub(value: Any, sensitive_values: tuple[str, ...] = ()) -> Any:
    """Return a sanitized copy suitable for status, diagnostics and reports."""
    variants: set[str] = set()
    for secret in sensitive_values:
        if isinstance(secret, str) and secret:
            variants.update((secret, quote(secret, safe=""), quote_plus(secret), html.escape(secret)))
    ordered = sorted(variants, key=len, reverse=True)

    def clean_string(text: str) -> str:
        text = _URL_RE.sub(lambda match: _scrub_url(match.group(0)), text)
        text = _HEADER_LINE_RE.sub(
            lambda match: match.group(1) + " " + REDACTED if sensitive_key(match.group(2)) else match.group(0), text)
        for secret in ordered:
            text = text.replace(secret, REDACTED)
        return text

    def walk(node: Any, depth: int = 0) -> Any:
        if depth > 64:
            return "[maximum output depth]"
        if isinstance(node, str):
            return clean_string(node)
        if isinstance(node, Mapping):
            # Keys belong to the status/report schema, not credential data.
            # Rewriting a key when a token equals e.g. "status" breaks callers.
            return {str(k): REDACTED if sensitive_key(k) else walk(v, depth + 1)
                    for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [walk(item, depth + 1) for item in node]
        return node
    return walk(value)
