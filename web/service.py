"""Services for reading SQli_Scanner reports and executing lab-scoped scans."""

from __future__ import annotations

import json
import logging
import math
import re
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import config
from analyzer import detector
from checks import (
    boolean_check,
    custom_check,
    error_check,
    probe_check,
    timing_check,
    union_check,
)
from core import baseline as baseline_mod
from core import parser, scope
from core.body import BodyError, parse_json_body
from core.http_import import preview_template
from core.intake import build_template, parse_form_input, parse_headers_input
from core.redaction import collect_sensitive_values, scrub
from core.payloads import PayloadError, normalize_custom_payloads
from core.requester import BudgetExhausted, Requester
from core.target import (
    RequestTemplate,
    TargetError,
    normalize_points,
    send_built,
    validate_template_for_points,
)
from reports import report as report_mod

log = logging.getLogger(__name__)

_GENERATED_TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})"
)
_GENERATED_REPORT_RE = re.compile(r"scan_\d{8}_\d{6}_\d{3}(?:_\d{3,})?\.json")
_BATCH_REPORT_RE = re.compile(r"batch_\d{8}_\d{6}_\d{3}(?:_\d{3,})?\.json")
_BATCH_STATES = ("idle", "running", "completed", "cancelled", "failed")
_BATCH_TARGET_STATUSES = (
    "pending",
    "running",
    "completed",
    "rejected",
    "failed",
    "cancelled",
    "skipped",
    "budget_exhausted",
)
_JOB_ENUMS = {
    "state": (("idle", "running", "completed", "cancelled", "failed"), "idle"),
    "mode": (("dry_run", "full"), "dry_run"),
    "method": (config.ALLOWED_METHODS, "GET"),
    "content_type": (config.POST_CONTENT_TYPES, "form"),
    "dbms": (config.PAYLOAD_PROFILES, "auto"),
    "context": (config.PAYLOAD_CONTEXTS, "auto"),
    "phase": (("idle", "csrf", "baseline", "error", "probe", "custom", "boolean",
               "union", "timing", "report", "done", "cancelled", "failed"), "idle"),
}
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.(json|csv)$")
_STATUS_PRIORITY = {
    "likely": 5,
    "potential": 4,
    "inconclusive": 3,
    "not_detected": 2,
    "not_tested": 1,
}


class ReportError(ValueError):
    """Base error for report loading or validation."""

    def __init__(self, message: str, status_code: int = 400, code: str = "report_error"):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class ScanValidationError(ValueError):
    """Raised when a scan request fails input or scope validation."""

    def __init__(self, message: str, code: str = "validation_error"):
        super().__init__(message)
        self.code = code


class ScanConflictError(RuntimeError):
    """Raised when attempting to start a scan while one is active, or cancel when idle."""


class _ScanCancelled(RuntimeError):
    """Internal cooperative cancellation signal raised between HTTP requests."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_target_base(summaries: list[dict[str, Any]]) -> str | None:
    if not isinstance(summaries, list):
        return None
    for summary in summaries:
        if not isinstance(summary, dict):
            continue
        observations = summary.get("observations")
        if not isinstance(observations, list):
            continue
        for obs in observations:
            if not isinstance(obs, dict):
                continue
            resp = obs.get("response")
            if not isinstance(resp, dict):
                continue
            raw_url = resp.get("url")
            if isinstance(raw_url, str) and raw_url:
                parsed = urlparse(raw_url)
                if parsed.scheme and parsed.netloc:
                    return urlunparse(
                        (parsed.scheme, parsed.netloc, parsed.path, "", "", "")
                    )
    return None


def _coerce_finite_float(
    value: Any,
    *,
    field_name: str,
    default: float = 0.0,
) -> float:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ReportError(
            f"Trường '{field_name}' trong báo cáo phải là số hợp lệ.",
            status_code=422,
            code="invalid_schema",
        )
    num = float(value)
    if not math.isfinite(num):
        raise ReportError(
            f"Trường '{field_name}' trong báo cáo phải là số hữu hạn.",
            status_code=422,
            code="invalid_schema",
        )
    return num


def _compute_timing_threshold(baseline: dict[str, Any]) -> float:
    median_t = _coerce_finite_float(
        baseline.get("median_time"), field_name="baseline.median_time", default=0.0
    )
    mad_t = _coerce_finite_float(
        baseline.get("mad_time"), field_name="baseline.mad_time", default=0.0
    )
    noise_floor = max(mad_t, 0.001)
    return median_t + config.TIMING_MAD_MULT * noise_floor + config.TIMING_DELTA_THRESHOLD


def _overall_status(summaries: list[dict[str, Any]]) -> str:
    if not isinstance(summaries, list) or not summaries:
        return "not_tested"
    best = "not_tested"
    best_rank = 0
    for s in summaries:
        if not isinstance(s, dict):
            continue
        st = str(s.get("status") or "not_tested")
        rank = _STATUS_PRIORITY.get(st, 0)
        if rank > best_rank:
            best = st
            best_rank = rank
    return best


def _validate_report_schema(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise ReportError(
            "Tệp báo cáo phải là đối tượng JSON hợp lệ.",
            status_code=422,
            code="invalid_schema",
        )
    baseline = data.get("baseline")
    if not isinstance(baseline, dict):
        raise ReportError(
            "Tệp báo cáo thiếu khối 'baseline' hợp lệ.",
            status_code=422,
            code="invalid_schema",
        )
    for num_field in ("median_time", "mad_time", "max_time", "median_response_length"):
        if num_field in baseline:
            _coerce_finite_float(
                baseline.get(num_field), field_name=f"baseline.{num_field}"
            )
    summaries = data.get("summaries")
    if not isinstance(summaries, list):
        raise ReportError(
            "Tệp báo cáo thiếu danh sách 'summaries' hợp lệ.",
            status_code=422,
            code="invalid_schema",
        )
    for idx, summary in enumerate(summaries):
        if not isinstance(summary, dict):
            raise ReportError(
                f"Phần tử summaries[{idx}] phải là đối tượng JSON hợp lệ.",
                status_code=422,
                code="invalid_schema",
            )
        observations = summary.get("observations")
        if observations is not None:
            if not isinstance(observations, list):
                raise ReportError(
                    f"Trường summaries[{idx}].observations phải là danh sách.",
                    status_code=422,
                    code="invalid_schema",
                )
            for obs_idx, obs in enumerate(observations):
                if not isinstance(obs, dict):
                    raise ReportError(
                        f"Phần tử summaries[{idx}].observations[{obs_idx}] phải là đối tượng JSON hợp lệ.",
                        status_code=422,
                        code="invalid_schema",
                    )
                resp = obs.get("response")
                if resp is not None and not isinstance(resp, dict):
                    raise ReportError(
                        f"Trường summaries[{idx}].observations[{obs_idx}].response phải là đối tượng JSON.",
                        status_code=422,
                        code="invalid_schema",
                    )
    return data


def discover_cookie_files(project_root: Path | None = None) -> list[str]:
    """Return relative filenames of candidate cookie files without reading contents."""
    root = (project_root or config.PROJECT_ROOT).resolve()
    if not root.is_dir():
        return []
    candidates: list[str] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_file():
            continue
        name = entry.name
        lower = name.lower()
        if lower == "cookie.txt" or lower.endswith(".cookie") or (
            lower.startswith("cookie") and lower.endswith(".txt")
        ):
            candidates.append(name)
    return candidates


def get_scope_policy_snapshot(project_root: Path | None = None) -> dict[str, Any]:
    """Read-only snapshot of active config scope rules and defaults."""
    max_batch_targets = int(getattr(config, "MAX_BATCH_TARGETS", 20))
    max_batch_total_requests = int(getattr(config, "MAX_BATCH_TOTAL_REQUESTS", 2000))
    return {
        "allowed_methods": list(config.ALLOWED_METHODS),
        "allowed_schemes": list(config.ALLOWED_SCHEMES),
        "allowed_ports": list(config.ALLOWED_PORTS),
        "allowed_hosts": list(config.ALLOWED_HOSTS),
        "allowed_cidrs": list(config.ALLOWED_CIDRS),
        "allow_loopback": bool(config.ALLOW_LOOPBACK),
        "duplicate_param_policy": config.DUPLICATE_PARAM_POLICY,
        "injection_locations": list(config.INJECTION_LOCATIONS),
        "payload_profiles": list(config.PAYLOAD_PROFILES),
        "payload_contexts": list(config.PAYLOAD_CONTEXTS),
        "post_content_types": list(config.POST_CONTENT_TYPES),
        "max_batch_targets": max_batch_targets,
        "max_batch_total_requests": max_batch_total_requests,
        "batch_limits": {
            "max_batch_targets": max_batch_targets,
            "max_batch_total_requests": max_batch_total_requests,
        },
        "defaults": {
            "max_requests": config.MAX_REQUESTS_PER_SCAN,
            "delay": config.REQUEST_DELAY,
            "timeout": config.TIMEOUT,
            "baseline_samples": config.BASELINE_SAMPLES,
            "boolean_rounds": config.BOOLEAN_ROUNDS,
            "max_union_columns": config.MAX_UNION_COLUMNS,
            "max_custom_payloads": config.MAX_CUSTOM_PAYLOADS,
            "max_custom_payload_len": config.MAX_CUSTOM_PAYLOAD_LEN,
            "timing_samples": config.TIMING_SAMPLES,
            "timing_delta_threshold": config.TIMING_DELTA_THRESHOLD,
            "timing_mad_mult": config.TIMING_MAD_MULT,
            "timing_differential_gap": config.TIMING_DIFFERENTIAL_MIN_GAP,
            "similarity_high": config.SIMILARITY_HIGH_THRESHOLD,
            "similarity_low": config.SIMILARITY_LOW_THRESHOLD,
            "method": "GET",
            "default_location": config.DEFAULT_INJECTION_LOCATION,
            "content_type": "form",
            "dbms": "auto",
            "context": "auto",
            "csrf_rotate": False,
            "max_batch_targets": max_batch_targets,
            "max_batch_total_requests": max_batch_total_requests,
        },
        "cookie_files": discover_cookie_files(project_root),
    }


class ReportStore:
    """Safe reader for JSON/CSV scan reports inside OUTPUT_DIR."""

    def __init__(self, output_dir: Path | str | None = None) -> None:
        self.output_dir = Path(output_dir) if output_dir else config.OUTPUT_DIR

    def _resolve_safe(self, filename: str, expected_ext: str) -> Path:
        if not filename or "/" in filename or "\\" in filename or ".." in filename:
            raise ReportError(
                "Tên tệp báo cáo không hợp lệ.",
                status_code=400,
                code="invalid_filename",
            )
        match = _SAFE_FILENAME_RE.match(filename)
        if not match or match.group(1).lower() != expected_ext.lower():
            raise ReportError(
                f"Chỉ chấp nhận tệp định dạng .{expected_ext}.",
                status_code=400,
                code="invalid_filename",
            )
        base_dir = self.output_dir.resolve()
        candidate = (base_dir / filename).resolve()
        if candidate.parent != base_dir:
            raise ReportError(
                "Từ chối truy cập tệp nằm ngoài thư mục báo cáo.",
                status_code=400,
                code="path_outside_output_dir",
            )
        if not candidate.is_file():
            raise ReportError(
                f"Không tìm thấy tệp báo cáo '{filename}'.",
                status_code=404,
                code="not_found",
            )
        return candidate

    def list_reports(self) -> list[dict[str, Any]]:
        if not self.output_dir.exists():
            return []
        base_dir = self.output_dir.resolve()
        items: list[dict[str, Any]] = []
        for path in base_dir.iterdir():
            if not path.is_file() or path.suffix.lower() != ".json":
                continue
            if not _SAFE_FILENAME_RE.match(path.name):
                continue
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if (
                    isinstance(raw, dict)
                    and "batch_id" in raw
                    and "targets" in raw
                    and "baseline" not in raw
                ):
                    continue
                data = _validate_report_schema(raw)
                baseline = data.get("baseline") or {}
                summaries = data.get("summaries") or []
                csv_path = path.with_suffix(".csv")
                mtime_iso = datetime.fromtimestamp(
                    path.stat().st_mtime, tz=timezone.utc
                ).isoformat()
                generated_at = str(data.get("generated_at") or mtime_iso)
                params_summary = [
                    {
                        "parameter": str(s.get("parameter") or ""),
                        "status": str(s.get("status") or "not_tested"),
                        "observations_count": len(s.get("observations") or []),
                    }
                    for s in summaries
                    if isinstance(s, dict)
                ]
                total_obs = sum(p["observations_count"] for p in params_summary)
                items.append(
                    {
                        "filename": path.name,
                        "generated_at": generated_at,
                        "target_base": _extract_target_base(summaries),
                        "baseline_stable": bool(baseline.get("is_stable", False)),
                        "baseline_median_time": _coerce_finite_float(
                            baseline.get("median_time"),
                            field_name="baseline.median_time",
                            default=0.0,
                        ),
                        "baseline_median_length": _coerce_finite_float(
                            baseline.get("median_response_length"),
                            field_name="baseline.median_response_length",
                            default=0.0,
                        ),
                        "parameters": params_summary,
                        "overall_status": _overall_status(summaries),
                        "total_observations": total_obs,
                        "has_csv": csv_path.is_file(),
                        "size_bytes": path.stat().st_size,
                    }
                )
            except (
                OSError,
                json.JSONDecodeError,
                ReportError,
                TypeError,
                ValueError,
                KeyError,
                AttributeError,
            ) as exc:
                log.warning("skipping unreadable report %s: %s", path.name, exc)
                continue
        items.sort(key=lambda r: (r["generated_at"], r["filename"]), reverse=True)
        return items

    def get_report(self, filename: str) -> dict[str, Any]:
        path = self._resolve_safe(filename, "json")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ReportError(
                f"Tệp JSON bị hỏng và không thể phân tích: {exc}",
                status_code=422,
                code="malformed_json",
            ) from exc
        except OSError as exc:
            raise ReportError(
                f"Không thể đọc tệp báo cáo: {exc}",
                status_code=500,
                code="read_error",
            ) from exc

        data = _validate_report_schema(raw)
        summaries = data.get("summaries") or []
        baseline = data.get("baseline") or {}
        csv_path = path.with_suffix(".csv")
        return {
            "filename": path.name,
            "has_csv": csv_path.is_file(),
            "target_base": _extract_target_base(summaries),
            "timing_threshold_default": _compute_timing_threshold(baseline),
            "report": data,
        }

    def get_download_path(self, filename: str, fmt: str) -> tuple[Path, str]:
        fmt_clean = (fmt or "json").lower()
        if fmt_clean not in ("json", "csv"):
            raise ReportError(
                "Định dạng tải xuống chỉ hỗ trợ 'json' hoặc 'csv'.",
                status_code=400,
                code="invalid_format",
            )
        json_path = self._resolve_safe(filename, "json")
        if fmt_clean == "json":
            return json_path, "application/json; charset=utf-8"
        csv_name = json_path.with_suffix(".csv").name
        csv_path = self._resolve_safe(csv_name, "csv")
        return csv_path, "text/csv; charset=utf-8"

    def diff_reports(self, base_filename: str, target_filename: str) -> dict[str, Any]:
        """Compare two reports safely inside OUTPUT_DIR using reports.diff."""
        if not base_filename or not target_filename:
            raise ReportError(
                "Cần cung cấp đủ tham số 'base' và 'target' để so sánh báo cáo.",
                status_code=400,
                code="missing_diff_params",
            )
        base_detail = self.get_report(base_filename)
        target_detail = self.get_report(target_filename)
        from reports.diff import compare_reports

        diff_result = compare_reports(base_detail["report"], target_detail["report"])
        return {
            "base_filename": base_detail["filename"],
            "target_filename": target_detail["filename"],
            **diff_result,
        }


_MAX_COOKIE_STRING_LEN = 8192


def _parse_headers_payload(raw: Any) -> dict[str, str]:
    try:
        return parse_headers_input(raw)
    except TargetError as exc:
        raise ScanValidationError(str(exc), code="invalid_header") from exc


def _parse_form_payload(raw: Any) -> dict[str, str]:
    try:
        return parse_form_input(raw)
    except TargetError as exc:
        raise ScanValidationError(str(exc), code="invalid_body") from exc


def _parse_json_payload(raw: Any) -> dict | list:
    try:
        return parse_json_body(raw if raw is not None else {})
    except BodyError as exc:
        raise ScanValidationError("Nội dung JSON không hợp lệ.", code="invalid_body") from exc


def _intake_template(payload: dict[str, Any]) -> RequestTemplate:
    try:
        return build_template(payload)
    except TargetError as exc:
        message = str(exc)
        code = "target_rejected"
        if "request_base64" not in payload:
            if message == "unsupported request method":
                code = "invalid_method"
            elif message == "unsupported request body encoding":
                code = "invalid_content_type"
            elif "body" in message.lower() or "json" in message.lower() or "form" in message.lower():
                code = "invalid_body"
            elif "header" in message.lower():
                code = "invalid_header"
            elif "csrf_rotate" in message.lower():
                code = "invalid_csrf_rotate"
        raise ScanValidationError(scrub(message), code=code) from exc


def preview_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Parse locally only: deliberately no scope/DNS, Requester or scan worker."""
    template = _intake_template(payload)
    if not template.url:
        raise ScanValidationError("Vui lòng nhập URL mục tiêu.", code="missing_url")
    try:
        return {"preview": preview_template(template)}
    except TargetError as exc:
        raise ScanValidationError(
            scrub(str(exc), template.sensitive_values), code="target_rejected"
        ) from exc


def _build_scan_options(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize one shared template plus detection options without network."""
    template = _intake_template(payload)
    location = str(payload.get("location") or config.DEFAULT_INJECTION_LOCATION).strip().lower()
    if location not in config.INJECTION_LOCATIONS:
        raise ScanValidationError(
            "Vị trí chèn không hợp lệ.",
            code="invalid_location",
        )

    dbms = str(payload.get("dbms") or "auto").strip().lower()
    if dbms not in config.PAYLOAD_PROFILES:
        raise ScanValidationError(
            "Hồ sơ payload DBMS không hợp lệ.",
            code="invalid_dbms",
        )

    context = str(payload.get("context") or "auto").strip().lower()
    if context not in config.PAYLOAD_CONTEXTS:
        raise ScanValidationError(
            "Ngữ cảnh payload không hợp lệ.",
            code="invalid_context",
        )

    raw_csrf_rotate = payload.get("csrf_rotate", False)
    if not isinstance(raw_csrf_rotate, bool):
        raise ScanValidationError(
            "Tùy chọn csrf_rotate phải là kiểu boolean.",
            code="invalid_csrf_rotate",
        )
    template.csrf_rotate = raw_csrf_rotate

    raw_custom = payload.get("custom_payloads")
    try:
        custom_payloads = normalize_custom_payloads(raw_custom)
    except PayloadError as exc:
        raise ScanValidationError(scrub(str(exc), template.sensitive_values), code="invalid_payload") from exc
    return {
        "template": template,
        "method": template.method,
        "location": location,
        "content_type": template.content_type,
        "data": template.data,
        "json_body": template.json_body,
        "headers": template.headers,
        "csrf_field": template.csrf_field,
        "csrf_rotate": raw_csrf_rotate,
        "dbms": dbms,
        "context": context,
        "custom_payloads": custom_payloads,
    }


def _parse_cookie_string(raw: str) -> list[tuple[str, str]]:
    """Parse a raw Cookie string (with optional 'Cookie:' prefix) into (k, v) pairs."""
    cleaned = raw.strip()
    if len(cleaned) > _MAX_COOKIE_STRING_LEN:
        raise ScanValidationError(
            "Chuỗi cookie vượt quá giới hạn 8KB.",
            code="invalid_cookie",
        )
    if cleaned.lower().startswith("cookie:"):
        cleaned = cleaned[len("cookie:") :].strip()
    # Allow multi-line files only if extra lines are blank; join non-empty lines safely
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    if not lines:
        raise ScanValidationError(
            "Nội dung cookie đang trống. Hãy nhập dạng 'PHPSESSID=...; security=low'.",
            code="invalid_cookie",
        )
    joined = "; ".join(lines)
    pairs: list[tuple[str, str]] = []
    for chunk in joined.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" not in chunk:
            raise ScanValidationError(
                "Định dạng cookie không hợp lệ. Mỗi mục cần có dạng 'ten=gia_tri' ngăn cách bằng dấu ';'.",
                code="invalid_cookie",
            )
        k, v = chunk.split("=", 1)
        key = k.strip()
        val = v.strip()
        if not key or any(ord(ch) < 32 for ch in key + val):
            raise ScanValidationError(
                "Chuỗi cookie chứa tên rỗng hoặc ký tự điều khiển không hợp lệ.",
                code="invalid_cookie",
            )
        pairs.append((key, val))
    if not pairs:
        raise ScanValidationError(
            "Không tìm thấy cặp khóa=giá_trị hợp lệ trong chuỗi cookie.",
            code="invalid_cookie",
        )
    return pairs


class _CancellableRequester(Requester):
    """Requester subclass adding cooperative cancellation and live progress hooks."""

    def __init__(
        self,
        *args: Any,
        cancel_event: threading.Event,
        on_progress: Any,
        cookie_pairs: list[tuple[str, str]] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._cancel_event = cancel_event
        self._on_progress = on_progress
        if cookie_pairs:
            for k, v in cookie_pairs:
                self.session.cookies.set(k, v)

    def request(self, method: str, url: str, **kwargs: Any):
        if self._cancel_event.is_set():
            raise _ScanCancelled("Phiên quét đã được dừng theo yêu cầu người dùng.")
        try:
            resp = super().request(method, url, **kwargs)
        finally:
            if self._on_progress:
                self._on_progress(self.stats.sent)
        if self._cancel_event.is_set():
            raise _ScanCancelled("Phiên quét đã được dừng theo yêu cầu người dùng.")
        return resp


@dataclass
class ScanJobState:
    job_id: str = ""
    state: str = "idle"
    mode: str = "dry_run"
    method: str = "GET"
    content_type: str = "form"
    dbms: str = "auto"
    context: str = "auto"
    csrf_rotate: bool = False
    url: str = ""
    params: list[str] = field(default_factory=list)
    cookie_label: str | None = None
    phase: str = "idle"
    requests_sent: int = 0
    request_budget: int = config.MAX_REQUESTS_PER_SCAN
    budget_hit: bool = False
    started_at: str | None = None
    finished_at: str | None = None
    error: str | None = None
    dry_run_result: dict[str, Any] | None = None
    report_filename: str | None = None
    summaries_brief: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, str]] = field(default_factory=list)
    sensitive_values: tuple[str, ...] = field(default=(), repr=False)

    def to_dict(self) -> dict[str, Any]:
        payload = scrub({
            "job_id": self.job_id,
            "state": self.state,
            "mode": self.mode,
            "method": self.method,
            "content_type": self.content_type,
            "dbms": self.dbms,
            "context": self.context,
            "csrf_rotate": self.csrf_rotate,
            "url": self.url,
            "params": list(self.params),
            "cookie_label": self.cookie_label,
            "phase": self.phase,
            "requests_sent": self.requests_sent,
            "request_budget": self.request_budget,
            "budget_hit": self.budget_hit,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error": self.error,
            "dry_run_result": self.dry_run_result,
            "report_filename": self.report_filename,
            "summaries_brief": list(self.summaries_brief),
            "events": list(self.events),
        }, self.sensitive_values)
        # Fixed typed metadata is not credential-bearing text. Restore only values
        # from canonical enums; messages, parameters and URLs remain scrubbed.
        for key, (allowed, fallback) in _JOB_ENUMS.items():
            value = getattr(self, key)
            payload[key] = value if value in allowed else fallback
        for source, result in zip(self.summaries_brief, payload["summaries_brief"]):
            status = source.get("status")
            result["status"] = status if status in _STATUS_PRIORITY else "not_tested"
        if re.fullmatch(r"[a-f0-9]{10}", self.job_id):
            payload["job_id"] = self.job_id
        if self.report_filename and _GENERATED_REPORT_RE.fullmatch(self.report_filename):
            payload["report_filename"] = self.report_filename
        for key in ("started_at", "finished_at"):
            value = getattr(self, key)
            if isinstance(value, str) and _GENERATED_TIMESTAMP_RE.fullmatch(value):
                payload[key] = value
        for source, result in zip(self.events, payload["events"]):
            value = source.get("time")
            if isinstance(value, str) and _GENERATED_TIMESTAMP_RE.fullmatch(value):
                result["time"] = value
        return payload


class ScanRunner:
    """Runs one lab-scoped scan or dry-run at a time on a background thread."""

    def __init__(
        self,
        output_dir: Path | str | None = None,
        project_root: Path | str | None = None,
    ) -> None:
        self.output_dir = Path(output_dir) if output_dir else config.OUTPUT_DIR
        self.project_root = (
            Path(project_root) if project_root else config.PROJECT_ROOT
        ).resolve()
        self._lock = threading.Lock()
        self._job = ScanJobState()
        self._cancel_event = threading.Event()
        self._thread: threading.Thread | None = None

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._job.to_dict()

    def _append_event(self, message: str) -> None:
        self._job.events.append({"time": _utc_now_iso(), "message": scrub(message, self._job.sensitive_values)})
        if len(self._job.events) > 50:
            self._job.events = self._job.events[-50:]

    def _resolve_cookie_file(self, raw_cookie_file: str | None) -> tuple[str | None, str | None]:
        if not raw_cookie_file or not str(raw_cookie_file).strip():
            return None, None
        raw = str(raw_cookie_file).strip()
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = (self.project_root / candidate).resolve()
        else:
            candidate = candidate.resolve()
        try:
            candidate.relative_to(self.project_root)
        except ValueError as exc:
            raise ScanValidationError(
                "Tệp cookie phải nằm trong thư mục dự án đã cấu hình.",
                code="cookie_outside_project",
            ) from exc
        if not candidate.is_file():
            raise ScanValidationError(
                f"Không tìm thấy tệp cookie '{Path(raw).name}'. Hãy kiểm tra đường dẫn tệp trên máy cục bộ.",
                code="cookie_not_found",
            )
        return str(candidate), candidate.name

    def start(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ScanValidationError("Dữ liệu yêu cầu phải là đối tượng JSON.")

        url = str(payload.get("url") or "").strip()
        if not url and "request_base64" not in payload:
            raise ScanValidationError(
                "Vui lòng nhập URL mục tiêu có kèm query string.",
                code="missing_url",
            )

        raw_params = payload.get("params")
        if isinstance(raw_params, str):
            allowlist = [p.strip() for p in raw_params.split(",") if p.strip()]
        elif isinstance(raw_params, list):
            allowlist = [str(p).strip() for p in raw_params if str(p).strip()]
        else:
            allowlist = []
        if not allowlist:
            raise ScanValidationError(
                "Cần chọn ít nhất một tham số trong allowlist để kiểm tra.",
                code="missing_params",
            )

        mode = str(payload.get("mode") or "dry_run").strip()
        if mode not in ("dry_run", "full"):
            raise ScanValidationError(
                "Chế độ chạy chỉ hỗ trợ 'dry_run' hoặc 'full'.",
                code="invalid_mode",
            )

        try:
            max_requests = int(
                payload.get("max_requests")
                if payload.get("max_requests") is not None
                else config.MAX_REQUESTS_PER_SCAN
            )
            delay = float(
                payload.get("delay")
                if payload.get("delay") is not None
                else config.REQUEST_DELAY
            )
            timeout = float(
                payload.get("timeout")
                if payload.get("timeout") is not None
                else config.TIMEOUT
            )
        except (TypeError, ValueError) as exc:
            raise ScanValidationError(
                "Thông số ngân sách, độ trễ hoặc timeout phải là số hợp lệ.",
                code="invalid_number",
            ) from exc

        if not (1 <= max_requests <= 500):
            raise ScanValidationError(
                "Ngân sách request tối đa phải nằm trong khoảng 1 đến 500.",
                code="invalid_budget",
            )
        if not (0.0 <= delay <= 10.0):
            raise ScanValidationError(
                "Độ trễ giữa các request phải nằm trong khoảng 0 đến 10 giây.",
                code="invalid_delay",
            )
        if not (1.0 <= timeout <= 60.0):
            raise ScanValidationError(
                "Timeout mỗi request phải nằm trong khoảng 1 đến 60 giây.",
                code="invalid_timeout",
            )

        template: RequestTemplate | None = None
        try:
            options = _build_scan_options(payload)
            template = options["template"]
            url = template.url
            if not url:
                raise ScanValidationError("Vui lòng nhập URL mục tiêu.", code="missing_url")
            points = normalize_points(allowlist, options["location"])
            scope.validate_url(url)
            validate_template_for_points(url, points, template)
            reflect_values = [template.original_value(p) for p in points]
            reflect_values = [v for v in reflect_values if v]
            template.seed_points(points)
            point_labels = [p.label for p in points]
        except scope.ScopeError as exc:
            raise ScanValidationError(
                f"URL bị chặn bởi kiểm soát phạm vi lab: {scrub(str(exc), template.sensitive_values if template else ())}",
                code="scope_rejected",
            ) from exc
        except (parser.ParserError, TargetError) as exc:
            raise ScanValidationError(
                f"Cấu hình điểm chèn/request không hợp lệ: {scrub(str(exc), template.sensitive_values if template else ())}",
                code="target_rejected",
            ) from exc

        cookie_path: str | None = None
        cookie_pairs: list[tuple[str, str]] | None = None
        cookie_label: str | None = None

        raw_cookie_string = payload.get("cookie_string")
        if raw_cookie_string is not None and str(raw_cookie_string).strip():
            cookie_pairs = _parse_cookie_string(str(raw_cookie_string))
            src_name = str(payload.get("cookie_source_name") or "").strip()
            if src_name:
                safe_src = Path(src_name).name[:80]
                cookie_label = f"tệp {safe_src} ({len(cookie_pairs)} khóa)"
            else:
                cookie_label = f"nhập trực tiếp ({len(cookie_pairs)} khóa)"
        else:
            cookie_path, cookie_label = self._resolve_cookie_file(
                payload.get("cookie_file")
            )

        with self._lock:
            if self._job.state == "running":
                raise ScanConflictError(
                    "Đang có một phiên quét khác chạy. Hãy đợi hoàn tất hoặc bấm dừng trước khi chạy phiên mới."
                )
            self._cancel_event = threading.Event()
            job_id = uuid.uuid4().hex[:10]
            self._job = ScanJobState(
                job_id=job_id,
                state="running",
                mode=mode,
                method=options["method"],
                content_type=options["content_type"],
                dbms=options["dbms"],
                context=options["context"],
                csrf_rotate=options["csrf_rotate"],
                url=url,
                sensitive_values=template.sensitive_values,
                params=point_labels,
                cookie_label=cookie_label,
                phase="baseline",
                requests_sent=0,
                request_budget=max_requests,
                started_at=_utc_now_iso(),
            )
            self._append_event(
                f"Khởi chạy phiên {'kiểm tra Baseline (dry-run)' if mode == 'dry_run' else 'quét đầy đủ'} "
                f"[{options['method']}/{options['content_type']}] cho tham số: {', '.join(point_labels)}"
            )
            snapshot = self._job.to_dict()

        worker = threading.Thread(
            target=self._run_worker,
            args=(
                job_id,
                url,
                point_labels,
                mode,
                cookie_path,
                cookie_pairs,
                max_requests,
                delay,
                timeout,
                template,
                reflect_values,
                options["dbms"],
                options["context"],
                options["custom_payloads"],
            ),
            daemon=True,
        )
        self._thread = worker
        worker.start()
        return snapshot

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            if self._job.state != "running":
                raise ScanConflictError("Hiện không có phiên quét nào đang chạy.")
            self._cancel_event.set()
            self._append_event("Đã nhận yêu cầu dừng phiên quét sau request hiện tại.")
            return self._job.to_dict()

    def _run_worker(
        self,
        job_id: str,
        url: str,
        allowlist: list[str],
        mode: str,
        cookie_path: str | None,
        cookie_pairs: list[tuple[str, str]] | None,
        max_requests: int,
        delay: float,
        timeout: float,
        template: RequestTemplate,
        reflect_values: list[str],
        dbms: str = "auto",
        context: str = "auto",
        custom_payloads: list[str] | None = None,
    ) -> None:
        def _on_progress(sent: int) -> None:
            with self._lock:
                if self._job.job_id == job_id:
                    self._job.requests_sent = sent

        requester: _CancellableRequester | None = None
        try:
            requester = _CancellableRequester(
                cookie_file=cookie_path,
                cookie_pairs=cookie_pairs,
                timeout=timeout,
                delay=delay,
                budget=max_requests,
                cancel_event=self._cancel_event,
                on_progress=_on_progress,
            )
            requester.sensitive_values = template.sensitive_values
            completed_phases: list[str] = []

            if template.csrf_field:
                with self._lock:
                    self._job.phase = "csrf"
                    self._append_event(
                        f"Đang lấy CSRF token cho trường '{template.csrf_field}'..."
                    )
                found = template.fetch_csrf_token(requester)
                completed_phases.append("csrf")
                with self._lock:
                    self._append_event(
                        f"Đã lấy CSRF token cho '{template.csrf_field}'."
                        if found
                        else f"Không tìm thấy CSRF token '{template.csrf_field}'; tiếp tục với body hiện có."
                    )

            with self._lock:
                self._job.phase = "baseline"
                self._append_event("Đang thu thập mẫu nền (baseline) đa mẫu...")

            baseline = baseline_mod.collect(
                url,
                requester,
                reflect_values=reflect_values,
                template=template,
            )
            completed_phases.append("baseline")

            baseline_dict = {
                "is_stable": baseline.is_stable,
                "is_dynamic": baseline.is_dynamic,
                "median_time": baseline.median_time,
                "mad_time": baseline.mad_time,
                "max_time": baseline.max_time,
                "median_response_length": baseline.median_response_length,
                "status_codes": sorted(baseline.status_codes),
                "similarity_scores": list(baseline.similarity_scores),
            }

            with self._lock:
                self._job.requests_sent = requester.stats.sent
                self._append_event(
                    f"Baseline hoàn tất: stable={baseline.is_stable}, median={baseline.median_time * 1000:.1f}ms, len={baseline.median_response_length:.0f}B."
                )

            if mode == "dry_run":
                with self._lock:
                    self._job.dry_run_result = baseline_dict
                    self._job.phase = "done"
                    self._job.state = "completed"
                    self._job.finished_at = _utc_now_iso()
                    self._append_event("Hoàn tất kiểm tra baseline (--dry-run).")
                return

            all_observations = []
            budget_hit = False
            checks = (
                (error_check, "error", {}),
                (probe_check, "probe", {}),
                (custom_check, "custom", {"payloads": custom_payloads or []}),
                (boolean_check, "boolean", {}),
                (union_check, "union", {}),
                (timing_check, "timing", {}),
            )
            for parameter in allowlist:
                for module, label, extra in checks:
                    if label == "custom" and not custom_payloads:
                        continue
                    if self._cancel_event.is_set():
                        raise _ScanCancelled(
                            "Phiên quét đã được dừng theo yêu cầu người dùng."
                        )
                    with self._lock:
                        self._job.phase = label
                        self._append_event(f"Đang chạy nhóm '{label}' cho tham số '{parameter}'...")
                    try:
                        obs = module.run(
                            url,
                            parameter,
                            allowlist,
                            baseline,
                            requester,
                            template=template,
                            profile=dbms,
                            context=context,
                            **extra,
                        )
                        all_observations.extend(obs)
                        if label not in completed_phases:
                            completed_phases.append(label)
                        with self._lock:
                            self._job.requests_sent = requester.stats.sent
                            self._append_event(
                                f"Hoàn tất {parameter}/{label}: {len(obs)} quan sát."
                            )
                    except BudgetExhausted as exc:
                        budget_hit = True
                        partial = getattr(exc, "partial", None) or []
                        if partial:
                            all_observations.extend(partial)
                        with self._lock:
                            self._job.budget_hit = True
                            self._job.requests_sent = requester.stats.sent
                            self._append_event(
                                f"Chạm trần ngân sách ({max_requests} request) ở {parameter}/{label} (giữ {len(partial)} quan sát). Tiến hành xuất phần đã thu thập."
                            )
                        break
                if budget_hit:
                    break

            with self._lock:
                self._job.phase = "report"
                self._append_event("Đang phân tích 5 trạng thái và xuất báo cáo JSON/CSV...")

            summaries = [
                detector.analyze(
                    parameter,
                    baseline,
                    [o for o in all_observations if o.parameter == parameter],
                )
                for parameter in allowlist
            ]
            waf_suspected = any(
                isinstance((s.evidence_summary or {}).get("waf"), dict)
                and bool((s.evidence_summary or {})["waf"].get("detected"))
                for s in summaries
            )
            scan_meta = {
                "target_url": url,
                "method": template.method,
                "content_type": template.content_type,
                "dbms": dbms,
                "context": context,
                "requests_sent": requester.stats.sent,
                "request_budget": max_requests,
                "budget_hit": budget_hit,
                "completed_phases": list(completed_phases),
                "waf_suspected": waf_suspected,
                "batch_id": None,
            }
            json_path, _csv_path = report_mod.write(
                baseline,
                summaries,
                self.output_dir,
                sensitive_values=template.sensitive_values,
                scan_meta=scan_meta,
            )

            with self._lock:
                self._job.dry_run_result = baseline_dict
                self._job.report_filename = json_path.name
                self._job.summaries_brief = [
                    {
                        "parameter": s.parameter,
                        "status": s.status,
                        "confidence_notes": list(s.confidence_notes),
                    }
                    for s in summaries
                ]
                self._job.requests_sent = requester.stats.sent
                self._job.budget_hit = budget_hit
                self._job.phase = "done"
                self._job.state = "completed"
                self._job.finished_at = _utc_now_iso()
                self._append_event(f"Đã xuất báo cáo: {json_path.name}")

        except _ScanCancelled as exc:
            with self._lock:
                self._job.state = "cancelled"
                self._job.phase = "cancelled"
                self._job.error = scrub(str(exc), template.sensitive_values)
                self._job.finished_at = _utc_now_iso()
                self._append_event(str(exc))
        except Exception as exc:
            log.error("scan worker failed: %s", scrub(str(exc), template.sensitive_values))
            with self._lock:
                self._job.state = "failed"
                self._job.phase = "failed"
                self._job.error = scrub(str(exc), template.sensitive_values)
                self._job.finished_at = _utc_now_iso()
                self._append_event(f"Lỗi thực thi: {exc}")

        finally:
            if requester is not None:
                requester.session.close()


def _collect_batch_sensitive_values(targets: list[dict[str, Any]]) -> tuple[str, ...]:
    secrets: list[str] = []
    for target in targets:
        if not isinstance(target, dict):
            continue
        url = target.get("url")
        raw_headers = target.get("headers")
        headers_dict: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            headers_dict = {
                str(k): str(v) for k, v in raw_headers.items() if isinstance(k, str)
            }
        elif isinstance(raw_headers, str) and raw_headers.strip():
            try:
                headers_dict = parse_headers_input(raw_headers)
            except TargetError:
                headers_dict = {}
        if isinstance(url, str) and url.strip():
            secrets.extend(collect_sensitive_values(url, headers_dict))
        elif headers_dict:
            secrets.extend(collect_sensitive_values("", headers_dict))
        raw_cookie = target.get("cookie_string")
        if isinstance(raw_cookie, str) and raw_cookie.strip():
            secrets.append(raw_cookie.strip())
            try:
                for _k, v in _parse_cookie_string(raw_cookie):
                    if v:
                        secrets.append(v)
            except ScanValidationError:
                pass
    return tuple(dict.fromkeys(s for s in secrets if s))


@dataclass
class BatchJobState:
    batch_id: str = ""
    state: str = "idle"
    total_targets: int = 0
    completed_targets: int = 0
    current_index: int = 0
    requests_sent: int = 0
    max_total_requests: int = field(
        default_factory=lambda: int(getattr(config, "MAX_BATCH_TOTAL_REQUESTS", 2000))
    )
    started_at: str | None = None
    finished_at: str | None = None
    error: str | None = None
    batch_report_filename: str | None = None
    targets: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, str]] = field(default_factory=list)
    sensitive_values: tuple[str, ...] = field(default=(), repr=False)

    def to_dict(self) -> dict[str, Any]:
        payload = scrub(
            {
                "batch_id": self.batch_id,
                "state": self.state,
                "total_targets": self.total_targets,
                "completed_targets": self.completed_targets,
                "current_index": self.current_index,
                "requests_sent": self.requests_sent,
                "max_total_requests": self.max_total_requests,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "error": self.error,
                "batch_report_filename": self.batch_report_filename,
                "targets": [dict(t) for t in self.targets],
                "events": [dict(e) for e in self.events],
            },
            self.sensitive_values,
        )
        payload["state"] = self.state if self.state in _BATCH_STATES else "idle"
        if re.fullmatch(r"[A-Za-z0-9_-]{6,32}", self.batch_id):
            payload["batch_id"] = self.batch_id
        if self.batch_report_filename and _BATCH_REPORT_RE.fullmatch(
            self.batch_report_filename
        ):
            payload["batch_report_filename"] = self.batch_report_filename
        for key in ("started_at", "finished_at"):
            value = getattr(self, key)
            if isinstance(value, str) and _GENERATED_TIMESTAMP_RE.fullmatch(value):
                payload[key] = value
        for source, result in zip(self.targets, payload["targets"]):
            st = source.get("status")
            if isinstance(st, str) and st in _BATCH_TARGET_STATUSES:
                result["status"] = st
            overall = source.get("overall_status")
            if isinstance(overall, str) and overall in _STATUS_PRIORITY:
                result["overall_status"] = overall
            rname = source.get("report_filename")
            if isinstance(rname, str) and _GENERATED_REPORT_RE.fullmatch(rname):
                result["report_filename"] = rname
        for source, result in zip(self.events, payload["events"]):
            value = source.get("time")
            if isinstance(value, str) and _GENERATED_TIMESTAMP_RE.fullmatch(value):
                result["time"] = value
        return payload


class BatchScanRunner:
    """Runs one sequential multi-target batch scan at a time on a background thread."""

    def __init__(
        self,
        output_dir: Path | str | None = None,
        project_root: Path | str | None = None,
    ) -> None:
        self.output_dir = Path(output_dir) if output_dir else config.OUTPUT_DIR
        self.project_root = (
            Path(project_root) if project_root else config.PROJECT_ROOT
        ).resolve()
        self._lock = threading.Lock()
        self._job = BatchJobState()
        self._cancel_event = threading.Event()
        self._thread: threading.Thread | None = None

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return self._job.to_dict()

    def _append_event(self, message: str) -> None:
        self._job.events.append(
            {
                "time": _utc_now_iso(),
                "message": scrub(message, self._job.sensitive_values),
            }
        )
        if len(self._job.events) > 80:
            self._job.events = self._job.events[-80:]

    def start(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ScanValidationError("Dữ liệu yêu cầu batch phải là đối tượng JSON.")

        raw_targets = payload.get("targets")
        if not isinstance(raw_targets, list) or not raw_targets:
            raise ScanValidationError(
                "Cần cung cấp danh sách 'targets' gồm ít nhất 1 mục tiêu.",
                code="missing_targets",
            )

        max_targets = int(getattr(config, "MAX_BATCH_TARGETS", 20))
        if len(raw_targets) > max_targets:
            raise ScanValidationError(
                f"Số lượng mục tiêu vượt quá giới hạn tối đa ({max_targets} mục tiêu/batch).",
                code="too_many_targets",
            )

        normalized_targets: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_targets):
            if not isinstance(item, dict):
                raise ScanValidationError(
                    f"Mục tiêu thứ {idx + 1} trong batch phải là đối tượng JSON.",
                    code="invalid_target",
                )
            normalized_targets.append(dict(item))

        max_cap = int(getattr(config, "MAX_BATCH_TOTAL_REQUESTS", 2000))
        raw_budget = payload.get("max_total_requests")
        if raw_budget is None:
            max_total_requests = max_cap
        else:
            if isinstance(raw_budget, bool) or not isinstance(raw_budget, int):
                raise ScanValidationError(
                    "Trần tổng ngân sách batch (max_total_requests) phải là số nguyên dương.",
                    code="invalid_budget",
                )
            max_total_requests = raw_budget
            if not (1 <= max_total_requests <= max_cap):
                raise ScanValidationError(
                    f"Trần tổng ngân sách batch phải nằm trong khoảng 1 đến {max_cap}.",
                    code="invalid_budget",
                )

        sensitive_values = _collect_batch_sensitive_values(normalized_targets)

        with self._lock:
            if self._job.state == "running":
                raise ScanConflictError(
                    "Đang có một phiên quét hàng loạt khác chạy. Hãy đợi hoàn tất hoặc bấm dừng trước khi chạy phiên mới."
                )
            self._cancel_event = threading.Event()
            batch_id = uuid.uuid4().hex[:10]
            initial_targets = [
                {
                    "index": idx,
                    "url": str(
                        t.get("url")
                        or t.get("request_file")
                        or f"target-{idx + 1}"
                    ),
                    "status": "pending",
                    "overall_status": None,
                    "report_filename": None,
                    "requests_sent": 0,
                    "error": None,
                }
                for idx, t in enumerate(normalized_targets)
            ]
            self._job = BatchJobState(
                batch_id=batch_id,
                state="running",
                total_targets=len(normalized_targets),
                completed_targets=0,
                current_index=0,
                requests_sent=0,
                max_total_requests=max_total_requests,
                started_at=_utc_now_iso(),
                targets=initial_targets,
                sensitive_values=sensitive_values,
            )
            self._append_event(
                f"Khởi chạy batch ({len(normalized_targets)} mục tiêu, trần {max_total_requests} request)."
            )
            snapshot = self._job.to_dict()

        worker = threading.Thread(
            target=self._run_worker,
            args=(batch_id, normalized_targets, max_total_requests),
            daemon=True,
        )
        self._thread = worker
        worker.start()
        return snapshot

    def cancel(self) -> dict[str, Any]:
        with self._lock:
            if self._job.state != "running":
                raise ScanConflictError("Hiện không có phiên quét hàng loạt nào đang chạy.")
            self._cancel_event.set()
            self._append_event("Đã nhận yêu cầu dừng phiên quét hàng loạt.")
            return self._job.to_dict()

    def _run_worker(
        self,
        batch_id: str,
        targets: list[dict[str, Any]],
        max_total_requests: int,
    ) -> None:
        def _on_progress(*args: Any, **kwargs: Any) -> None:
            event: dict[str, Any] = {}
            if args and isinstance(args[0], dict):
                event = args[0]
            elif kwargs:
                event = kwargs
            elif len(args) >= 2 and isinstance(args[0], int):
                event = {"index": args[0], "status": str(args[1])}
                if len(args) >= 3 and isinstance(args[2], dict):
                    event.update(args[2])

            with self._lock:
                if self._job.batch_id != batch_id:
                    return
                target_ev = event.get("target") if isinstance(event.get("target"), dict) else event
                idx = event.get("index")
                if not isinstance(idx, int) and isinstance(target_ev.get("index"), int):
                    idx = target_ev.get("index")
                if isinstance(idx, int) and 0 <= idx < len(self._job.targets):
                    self._job.current_index = idx
                    entry = self._job.targets[idx]
                    url_val = target_ev.get("target_url") or target_ev.get("url")
                    if url_val is not None:
                        entry["url"] = str(url_val)
                    for field_key in (
                        "status",
                        "overall_status",
                        "requests_sent",
                        "error",
                    ):
                        if field_key in target_ev and target_ev[field_key] is not None:
                            entry[field_key] = target_ev[field_key]
                    report_fname = target_ev.get("report_filename") or target_ev.get("report_json")
                    if not report_fname and target_ev.get("report_path"):
                        report_fname = Path(str(target_ev["report_path"])).name
                    if report_fname:
                        entry["report_filename"] = str(report_fname)
                for req_key in ("requests_used", "total_requests_sent", "requests_sent"):
                    if isinstance(event.get(req_key), int):
                        self._job.requests_sent = event[req_key]
                        break
                if isinstance(event.get("completed_targets"), int):
                    self._job.completed_targets = event["completed_targets"]
                else:
                    self._job.completed_targets = sum(
                        1
                        for t in self._job.targets
                        if t.get("status")
                        in ("completed", "rejected", "failed", "cancelled", "skipped", "budget_exhausted")
                    )
                msg = event.get("message")
                if isinstance(msg, str) and msg.strip():
                    self._append_event(msg.strip())
                elif isinstance(idx, int) and 0 <= idx < len(self._job.targets):
                    st = self._job.targets[idx].get("status")
                    self._append_event(
                        f"Mục tiêu {idx + 1}/{self._job.total_targets}: {st}"
                    )

        try:
            from core.batch import run_batch

            result = run_batch(
                targets,
                output_dir=self.output_dir,
                max_total_requests=max_total_requests,
                project_root=self.project_root,
                cancel_event=self._cancel_event,
                on_progress=_on_progress,
            )

            with self._lock:
                if self._job.batch_id != batch_id:
                    return
                if isinstance(result, dict):
                    res_targets = result.get("targets")
                    if isinstance(res_targets, list):
                        merged: list[dict[str, Any]] = []
                        for idx, item in enumerate(res_targets):
                            if not isinstance(item, dict):
                                continue
                            report_fname = item.get("report_filename") or item.get("report_json")
                            if not report_fname and item.get("report_path"):
                                report_fname = Path(str(item["report_path"])).name
                            merged.append(
                                {
                                    "index": item.get("index", idx),
                                    "url": item.get("target_url")
                                    or item.get("url")
                                    or (
                                        self._job.targets[idx]["url"]
                                        if idx < len(self._job.targets)
                                        else f"target-{idx + 1}"
                                    ),
                                    "status": str(item.get("status") or "completed"),
                                    "overall_status": item.get("overall_status"),
                                    "report_filename": report_fname,
                                    "requests_sent": int(item.get("requests_sent") or 0),
                                    "error": item.get("error"),
                                }
                            )
                        self._job.targets = merged
                    total_sent = result.get("requests_used")
                    if total_sent is None:
                        total_sent = result.get("total_requests_sent")
                    if total_sent is None:
                        total_sent = result.get("requests_sent")
                    if isinstance(total_sent, int):
                        self._job.requests_sent = total_sent
                    else:
                        self._job.requests_sent = sum(
                            int(t.get("requests_sent") or 0) for t in self._job.targets
                        )
                    batch_rep = (
                        result.get("batch_report_filename")
                        or result.get("batch_report")
                        or result.get("batch_report_path")
                        or result.get("summary_report")
                    )
                    if batch_rep:
                        self._job.batch_report_filename = Path(str(batch_rep)).name
                    self._job.completed_targets = sum(
                        1
                        for t in self._job.targets
                        if t.get("status")
                        in ("completed", "rejected", "failed", "cancelled", "skipped", "budget_exhausted")
                    )
                    cancelled = (
                        bool(result.get("cancelled"))
                        or result.get("state") == "cancelled"
                        or self._cancel_event.is_set()
                    )
                else:
                    cancelled = self._cancel_event.is_set()

                self._job.state = "cancelled" if cancelled else "completed"
                self._job.finished_at = _utc_now_iso()
                self._append_event(
                    "Phiên quét hàng loạt đã dừng theo yêu cầu."
                    if cancelled
                    else f"Hoàn tất batch ({self._job.completed_targets}/{self._job.total_targets} mục tiêu)."
                )
        except Exception as exc:
            log.error(
                "batch worker failed: %s",
                scrub(str(exc), self._job.sensitive_values),
            )
            with self._lock:
                if self._job.batch_id != batch_id:
                    return
                self._job.state = "failed"
                self._job.error = scrub(str(exc), self._job.sensitive_values)
                self._job.finished_at = _utc_now_iso()
                self._append_event(f"Lỗi thực thi batch: {exc}")
