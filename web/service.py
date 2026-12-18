"""Services for reading SQli_Scanner reports and executing lab-scoped scans."""

from __future__ import annotations

import json
import logging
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
from checks import boolean_check, error_check, timing_check, union_check
from core import baseline as baseline_mod
from core import parser, scope
from core.requester import BudgetExhausted, Requester
from reports import report as report_mod

log = logging.getLogger(__name__)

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
    for summary in summaries:
        observations = summary.get("observations") or []
        for obs in observations:
            resp = obs.get("response") or {}
            raw_url = resp.get("url")
            if isinstance(raw_url, str) and raw_url:
                parsed = urlparse(raw_url)
                if parsed.scheme and parsed.netloc:
                    return urlunparse(
                        (parsed.scheme, parsed.netloc, parsed.path, "", "", "")
                    )
    return None


def _compute_timing_threshold(baseline: dict[str, Any]) -> float:
    median_t = float(baseline.get("median_time") or 0.0)
    mad_t = float(baseline.get("mad_time") or 0.0)
    noise_floor = max(mad_t, 0.001)
    return median_t + config.TIMING_MAD_MULT * noise_floor + config.TIMING_DELTA_THRESHOLD


def _overall_status(summaries: list[dict[str, Any]]) -> str:
    if not summaries:
        return "not_tested"
    best = "not_tested"
    best_rank = 0
    for s in summaries:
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
    if not isinstance(data.get("baseline"), dict):
        raise ReportError(
            "Tệp báo cáo thiếu khối 'baseline' hợp lệ.",
            status_code=422,
            code="invalid_schema",
        )
    if not isinstance(data.get("summaries"), list):
        raise ReportError(
            "Tệp báo cáo thiếu danh sách 'summaries' hợp lệ.",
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
    return {
        "allowed_methods": list(config.ALLOWED_METHODS),
        "allowed_schemes": list(config.ALLOWED_SCHEMES),
        "allowed_ports": list(config.ALLOWED_PORTS),
        "allowed_hosts": list(config.ALLOWED_HOSTS),
        "allowed_cidrs": list(config.ALLOWED_CIDRS),
        "allow_loopback": bool(config.ALLOW_LOOPBACK),
        "duplicate_param_policy": config.DUPLICATE_PARAM_POLICY,
        "defaults": {
            "max_requests": config.MAX_REQUESTS_PER_SCAN,
            "delay": config.REQUEST_DELAY,
            "timeout": config.TIMEOUT,
            "baseline_samples": config.BASELINE_SAMPLES,
            "boolean_rounds": config.BOOLEAN_ROUNDS,
            "max_union_columns": config.MAX_UNION_COLUMNS,
            "timing_samples": config.TIMING_SAMPLES,
            "timing_delta_threshold": config.TIMING_DELTA_THRESHOLD,
            "timing_mad_mult": config.TIMING_MAD_MULT,
            "similarity_high": config.SIMILARITY_HIGH_THRESHOLD,
            "similarity_low": config.SIMILARITY_LOW_THRESHOLD,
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
                data = _validate_report_schema(raw)
            except (OSError, json.JSONDecodeError, ReportError) as exc:
                log.warning("skipping unreadable report %s: %s", path.name, exc)
                continue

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
                    "baseline_median_time": float(baseline.get("median_time") or 0.0),
                    "baseline_median_length": float(
                        baseline.get("median_response_length") or 0.0
                    ),
                    "parameters": params_summary,
                    "overall_status": _overall_status(summaries),
                    "total_observations": total_obs,
                    "has_csv": csv_path.is_file(),
                    "size_bytes": path.stat().st_size,
                }
            )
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


_MAX_COOKIE_STRING_LEN = 8192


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

    def get(self, url: str, **kwargs: Any):
        if self._cancel_event.is_set():
            raise _ScanCancelled("Phiên quét đã được dừng theo yêu cầu người dùng.")
        try:
            resp = super().get(url, **kwargs)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "state": self.state,
            "mode": self.mode,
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
        }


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
        self._job.events.append({"time": _utc_now_iso(), "message": message})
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
        if not url:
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

        try:
            scope.validate_url(url)
            _, pairs = parser.split_params(url)
            parser.validate_allowlist(pairs, allowlist)
        except scope.ScopeError as exc:
            raise ScanValidationError(
                f"URL bị chặn bởi kiểm soát phạm vi lab: {exc}",
                code="scope_rejected",
            ) from exc
        except parser.ParserError as exc:
            raise ScanValidationError(
                f"Tham số allowlist không hợp lệ: {exc}",
                code="parser_rejected",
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
                url=url,
                params=allowlist,
                cookie_label=cookie_label,
                phase="baseline",
                requests_sent=0,
                request_budget=max_requests,
                started_at=_utc_now_iso(),
            )
            self._append_event(
                f"Khởi chạy phiên {'kiểm tra Baseline (dry-run)' if mode == 'dry_run' else 'quét đầy đủ'} cho tham số: {', '.join(allowlist)}"
            )
            snapshot = self._job.to_dict()

        worker = threading.Thread(
            target=self._run_worker,
            args=(
                job_id,
                url,
                allowlist,
                mode,
                cookie_path,
                cookie_pairs,
                max_requests,
                delay,
                timeout,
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
    ) -> None:
        def _on_progress(sent: int) -> None:
            with self._lock:
                if self._job.job_id == job_id:
                    self._job.requests_sent = sent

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

            reflect_values = [parser.get_param(url, p) or "" for p in allowlist]
            reflect_values = [v for v in reflect_values if v]

            with self._lock:
                self._job.phase = "baseline"
                self._append_event("Đang thu thập mẫu nền (baseline) đa mẫu...")

            baseline = baseline_mod.collect(
                url, requester, reflect_values=reflect_values
            )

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
                (error_check, "error"),
                (boolean_check, "boolean"),
                (union_check, "union"),
                (timing_check, "timing"),
            )
            for parameter in allowlist:
                for module, label in checks:
                    if self._cancel_event.is_set():
                        raise _ScanCancelled(
                            "Phiên quét đã được dừng theo yêu cầu người dùng."
                        )
                    with self._lock:
                        self._job.phase = label
                        self._append_event(f"Đang chạy nhóm '{label}' cho tham số '{parameter}'...")
                    try:
                        obs = module.run(url, parameter, allowlist, baseline, requester)
                        all_observations.extend(obs)
                        with self._lock:
                            self._job.requests_sent = requester.stats.sent
                            self._append_event(
                                f"Hoàn tất {parameter}/{label}: {len(obs)} quan sát."
                            )
                    except BudgetExhausted:
                        budget_hit = True
                        with self._lock:
                            self._job.budget_hit = True
                            self._job.requests_sent = requester.stats.sent
                            self._append_event(
                                f"Chạm trần ngân sách ({max_requests} request) ở {parameter}/{label}. Tiến hành xuất phần đã thu thập."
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
            json_path, _csv_path = report_mod.write(baseline, summaries, self.output_dir)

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
                self._job.error = str(exc)
                self._job.finished_at = _utc_now_iso()
                self._append_event(str(exc))
        except Exception as exc:
            log.exception("scan worker failed")
            with self._lock:
                self._job.state = "failed"
                self._job.phase = "failed"
                self._job.error = str(exc)
                self._job.finished_at = _utc_now_iso()
                self._append_event(f"Lỗi thực thi: {exc}")
