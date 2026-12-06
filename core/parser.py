"""Phân tích URL, bảo toàn thứ tự, chính sách tham số trùng tên."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import config


class ParserError(ValueError):
    """Query string hoặc allowlist không hợp lệ."""


def split_params(url: str) -> tuple[str, list[tuple[str, str]]]:
    parsed = urlparse(url)
    return parsed.geturl(), parse_qsl(parsed.query, keep_blank_values=True)


def validate_allowlist(pairs: list[tuple[str, str]], allowlist: list[str]) -> None:
    keys = [k for k, _ in pairs]
    for name in allowlist:
        if name not in keys:
            raise ParserError(f"parameter {name!r} not present in URL query")
    if config.DUPLICATE_PARAM_POLICY == "reject":
        for name in allowlist:
            count = keys.count(name)
            if count > 1:
                raise ParserError(
                    f"parameter {name!r} appears {count} times; "
                    "DUPLICATE_PARAM_POLICY='reject'"
                )


def get_param(url: str, name: str) -> str | None:
    _, pairs = split_params(url)
    for k, v in pairs:
        if k == name:
            return v
    return None


def set_param(url: str, name: str, value: str, allowlist: list[str]) -> str:
    if name not in allowlist:
        raise ParserError(f"refusing to modify non-allowlisted parameter {name!r}")
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    rebuilt = [(k, value if k == name else v) for k, v in pairs]
    return urlunparse(parsed._replace(query=urlencode(rebuilt)))