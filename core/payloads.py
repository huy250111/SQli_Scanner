"""Đọc và kiểm tra danh sách payload tùy chỉnh (chỉ dữ liệu, không thực thi)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import config

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


class PayloadError(ValueError):
    """Tệp payload hoặc danh sách payload tùy chỉnh không hợp lệ."""


def normalize_custom_payloads(raw) -> list[str]:
    """Chuẩn hóa đầu vào (chuỗi nhiều dòng hoặc danh sách) thành payload hợp lệ."""
    if raw is None or raw == "":
        return []
    if isinstance(raw, str):
        items = [line for line in raw.splitlines()]
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    else:
        raise PayloadError(
            "Danh sách payload tùy chỉnh phải là chuỗi nhiều dòng hoặc mảng."
        )

    payloads: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not isinstance(item, str):
            raise PayloadError("Mỗi payload tùy chỉnh phải là chuỗi.")
        text = item.strip()
        if not text:
            continue
        if len(text) > config.MAX_CUSTOM_PAYLOAD_LEN:
            raise PayloadError(
                f"Payload dài quá {config.MAX_CUSTOM_PAYLOAD_LEN} ký tự: {text[:40]!r}..."
            )
        if _CONTROL_RE.search(text):
            raise PayloadError("Payload chứa ký tự điều khiển không hợp lệ.")
        if text in seen:
            continue
        seen.add(text)
        payloads.append(text)
        if len(payloads) > config.MAX_CUSTOM_PAYLOADS:
            raise PayloadError(
                f"Chỉ cho phép tối đa {config.MAX_CUSTOM_PAYLOADS} payload tùy chỉnh."
            )
    return payloads


def load_payload_file(path: Path | str) -> list[str]:
    """Đọc tệp JSON: mảng chuỗi hoặc object có khóa 'payloads'."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PayloadError(f"Không đọc được tệp payload: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PayloadError(f"Tệp payload không phải JSON hợp lệ: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("payloads")
    if not isinstance(data, list):
        raise PayloadError(
            "Tệp payload phải là mảng chuỗi hoặc object có khóa 'payloads'."
        )
    return normalize_custom_payloads(data)
