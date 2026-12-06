"""Chuẩn hóa phản hồi: bóc token động, timestamp, reflection."""

from __future__ import annotations

import html
import re

_TOKEN_NAME = r"(?:csrf[_-]?token|user_token|_token|authenticity[_-]?token|nonce)"
_CSRF = re.compile(
    rf"({_TOKEN_NAME})"
    r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=_\-]{8,})",
    re.IGNORECASE,
)
_INPUT_TAG = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_INPUT_TOKEN_NAME = re.compile(
    rf"""\bname\s*=\s*(?:"{_TOKEN_NAME}"|'{_TOKEN_NAME}'|{_TOKEN_NAME}\b)""",
    re.IGNORECASE,
)
_INPUT_VALUE = re.compile(
    r"""(\bvalue\s*=\s*)(?:"[^"]+"|'[^']+'|[^\s>]+)""",
    re.IGNORECASE,
)
_TIMESTAMP = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_HEX_BLOB = re.compile(r"\b[A-Fa-f0-9]{24,}\b")
_WS = re.compile(r"\s+")
_HTML_TAG = re.compile(r"<[^>]+>")


def _strip_input_token(match: re.Match[str]) -> str:
    """Thay giá trị token động trong thẻ <input> có tên thuộc nhóm CSRF/nonce."""
    tag = match.group(0)
    if not _INPUT_TOKEN_NAME.search(tag):
        return tag
    return _INPUT_VALUE.sub(r'\1"<TOKEN>"', tag)


def _reflect_variants(raw: str) -> list[str]:
    """Sinh các dạng phản chiếu thô và HTML-encoded (hex/decimal) theo thứ tự dài giảm dần."""
    base_forms = (raw, html.escape(raw, quote=False))
    single_quotes = ("'", "&#x27;", "&#39;", "&#039;")
    double_quotes = ('"', "&quot;", "&#34;")
    variants: list[str] = []
    for base in base_forms:
        for sq in single_quotes if "'" in base else ("'",):
            with_sq = base.replace("'", sq) if sq != "'" else base
            for dq in double_quotes if '"' in base else ('"',):
                variants.append(with_sq.replace('"', dq) if dq != '"' else with_sq)
    unique = list(dict.fromkeys(variants))
    unique.sort(key=len, reverse=True)
    return unique


def normalize(body: str, reflect_values: list[str] | None = None) -> str:
    text = body or ""
    for raw in reflect_values or []:
        if not raw:
            continue
        for variant in _reflect_variants(raw):
            text = text.replace(variant, "<REFLECT>")
    text = _INPUT_TAG.sub(_strip_input_token, text)
    text = _CSRF.sub(r"\1=<TOKEN>", text)
    text = _TIMESTAMP.sub("<TS>", text)
    text = _HEX_BLOB.sub("<HEX>", text)
    text = _WS.sub(" ", text).strip()
    return text


def text_content(body: str) -> str:
    """Bóc tag HTML, trả văn bản hiển thị."""
    without_tags = _HTML_TAG.sub(" ", body or "")
    return _WS.sub(" ", without_tags).strip()