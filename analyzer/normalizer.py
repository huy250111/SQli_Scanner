"""Chuẩn hóa phản hồi: bóc token động, timestamp, reflection."""

from __future__ import annotations

import html
import re

_CSRF = re.compile(
    r"(csrf[_-]?token|_token|authenticity[_-]?token|nonce)"
    r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-]{8,})",
    re.IGNORECASE,
)
_TIMESTAMP = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_HEX_BLOB = re.compile(r"\b[A-Fa-f0-9]{24,}\b")
_WS = re.compile(r"\s+")
_HTML_TAG = re.compile(r"<[^>]+>")


def normalize(body: str, reflect_values: list[str] | None = None) -> str:
    text = body or ""
    for raw in reflect_values or []:
        if not raw:
            continue
        text = text.replace(raw, "<REFLECT>")
        text = text.replace(html.escape(raw), "<REFLECT>")
        text = text.replace(html.escape(raw, quote=False), "<REFLECT>")
    text = _CSRF.sub(r"\1=<TOKEN>", text)
    text = _TIMESTAMP.sub("<TS>", text)
    text = _HEX_BLOB.sub("<HEX>", text)
    text = _WS.sub(" ", text).strip()
    return text


def text_content(body: str) -> str:
    """Bóc tag HTML, trả văn bản hiển thị."""
    without_tags = _HTML_TAG.sub(" ", body or "")
    return _WS.sub(" ", without_tags).strip()