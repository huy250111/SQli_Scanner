"""Sequential multi-target batch runner with per-target scope and budget caps."""

from __future__ import annotations

import base64
import json
import logging
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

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
from core.intake import build_template
from core.payloads import PayloadError, load_payload_file, normalize_custom_payloads
from core.redaction import scrub
from core.requester import BudgetExhausted, Requester
from core.target import (
    RequestTemplate,
    TargetError,
    normalize_points,
    validate_template_for_points,
)
from reports import report as report_mod

log = logging.getLogger(__name__)

MAX_BATCH_FILE_BYTES = 512 * 1024

_STATUS_PRIORITY: dict[str, int] = {
    "likely": 5,
    "potential": 4,
    "inconclusive": 3,
    "not_detected": 2,
    "not_tested": 1,
}


class BatchError(ValueError):
    """Invalid batch manifest or batch-level configuration."""


class _BatchCancelled(RuntimeError):
    """Internal signal raised when cancel_event is set during a batch target."""


class _CancellableRequester(Requester):
    """Requester that respects a threading.Event cancellation flag."""

    def __init__(
        self,
        *args: Any,
        cookie_pairs: list[tuple[str, str]] | None = None,
        cancel_event: threading.Event | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._cancel_event = cancel_event
        if cookie_pairs:
            for k, v in cookie_pairs:
                self.session.cookies.set(k, v)

    def request(self, *args: Any, **kwargs: Any):  # type: ignore[override]
        if self._cancel_event is not None and self._cancel_event.is_set():
            raise _BatchCancelled("batch cancelled")
        resp = super().request(*args, **kwargs)
        if self._cancel_event is not None and self._cancel_event.is_set():
            raise _BatchCancelled("batch cancelled")
        return resp


def _max_batch_targets() -> int:
    return int(getattr(config, "MAX_BATCH_TARGETS", 20))


def _max_batch_total_requests() -> int:
    return int(getattr(config, "MAX_BATCH_TOTAL_REQUESTS", 2000))


def _overall_status(summaries: list[Any]) -> str:
    if not summaries:
        return "not_tested"
    best = "not_tested"
    best_rank = 0
    for s in summaries:
        st = str(getattr(s, "status", "not_tested") or "not_tested")
        rank = _STATUS_PRIORITY.get(st, 0)
        if rank > best_rank:
            best = st
            best_rank = rank
    return best


def _parse_cookie_string(raw: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for chunk in raw.strip().split(";"):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        k, v = chunk.split("=", 1)
        k = k.strip()
        if k:
            pairs.append((k, v.strip()))
    return pairs


@dataclass
class BatchTargetSpec:
    url: str = ""
    params: list[str] | str = ""
    label: str = ""
    method: str | None = None
    location: str = config.DEFAULT_INJECTION_LOCATION
    content_type: str | None = None
    data: Any = None
    json_data: Any = None
    headers: Any = None
    request_file: str | None = None
    request_base64: str | None = None
    request_scheme: str | None = None
    include_request_credentials: bool = False
    csrf_field: str | None = None
    csrf_rotate: bool = False
    cookie_file: str | None = None
    cookie_string: str | None = None
    dbms: str = "auto"
    context: str = "auto"
    max_requests: int | None = None
    delay: float | None = None
    timeout: float | None = None
    custom_payloads: list[str] | None = None
    payload_file: str | None = None
    dry_run: bool = False

    @classmethod
    def from_dict(
        cls,
        item: dict[str, Any],
        *,
        base_dir: Path | None = None,
    ) -> "BatchTargetSpec":
        if not isinstance(item, dict):
            raise BatchError("each batch target must be an object")
        req_file = item.get("request_file")
        if req_file is not None:
            if not isinstance(req_file, str) or not req_file.strip():
                raise BatchError("request_file must be a non-empty string")
            req_path = Path(req_file.strip())
            if base_dir is not None and not req_path.is_absolute():
                req_file = str((base_dir / req_path).resolve())
            else:
                req_file = req_file.strip()
        payload_file = item.get("payload_file")
        if payload_file is not None:
            if not isinstance(payload_file, str) or not payload_file.strip():
                raise BatchError("payload_file must be a non-empty string")
            p_path = Path(payload_file.strip())
            if base_dir is not None and not p_path.is_absolute():
                payload_file = str((base_dir / p_path).resolve())
            else:
                payload_file = payload_file.strip()
        raw_params = item.get("params", "")
        if not isinstance(raw_params, (str, list)):
            raise BatchError("params must be a string or list of strings")
        return cls(
            url=str(item.get("url") or "").strip(),
            params=raw_params,
            label=str(item.get("label") or "").strip(),
            method=item.get("method"),
            location=str(item.get("location") or config.DEFAULT_INJECTION_LOCATION),
            content_type=item.get("content_type"),
            data=item.get("data"),
            json_data=item.get("json_data") if "json_data" in item else item.get("json"),
            headers=item.get("headers"),
            request_file=req_file,
            request_base64=item.get("request_base64"),
            request_scheme=item.get("request_scheme"),
            include_request_credentials=bool(item.get("include_request_credentials", False)),
            csrf_field=item.get("csrf_field"),
            csrf_rotate=bool(item.get("csrf_rotate", False)),
            cookie_file=item.get("cookie_file"),
            cookie_string=item.get("cookie_string"),
            dbms=str(item.get("dbms") or "auto"),
            context=str(item.get("context") or "auto"),
            max_requests=int(item["max_requests"]) if item.get("max_requests") is not None else None,
            delay=float(item["delay"]) if item.get("delay") is not None else None,
            timeout=float(item["timeout"]) if item.get("timeout") is not None else None,
            custom_payloads=item.get("custom_payloads"),
            payload_file=payload_file,
            dry_run=bool(item.get("dry_run", False)),
        )


def load_batch_file(path: Path | str) -> list[BatchTargetSpec]:
    """Load a batch manifest from JSON (list or {"targets": [...]}) or URL|params text."""
    file_path = Path(path)
    try:
        raw_bytes = file_path.read_bytes()
    except OSError as exc:
        raise BatchError(f"cannot read batch file: {exc}") from exc
    if len(raw_bytes) > MAX_BATCH_FILE_BYTES:
        raise BatchError("batch file exceeds size limit")
    try:
        text = raw_bytes.decode("utf-8", "strict")
    except UnicodeError as exc:
        raise BatchError("batch file must be valid UTF-8") from exc

    stripped = text.strip()
    if not stripped:
        raise BatchError("batch file is empty")

    base_dir = file_path.resolve().parent
    specs: list[BatchTargetSpec] = []

    if stripped[0] in ("{", "["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise BatchError(f"invalid JSON batch manifest: {exc.msg}") from exc
        if isinstance(data, dict):
            items = data.get("targets")
            if not isinstance(items, list):
                raise BatchError("JSON batch object must contain a 'targets' list")
        elif isinstance(data, list):
            items = data
        else:
            raise BatchError("JSON batch manifest must be a list or an object with 'targets'")
        for item in items:
            specs.append(BatchTargetSpec.from_dict(item, base_dir=base_dir))
    else:
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            url = parts[0]
            params = parts[1] if len(parts) >= 2 else ""
            method = parts[2].upper() if len(parts) >= 3 and parts[2] else None
            if not url:
                raise BatchError(f"missing URL on line {line_no}")
            specs.append(BatchTargetSpec(url=url, params=params, method=method))

    if not specs:
        raise BatchError("batch file contains no targets")
    max_targets = _max_batch_targets()
    if len(specs) > max_targets:
        raise BatchError(f"batch exceeds maximum of {max_targets} targets")
    return specs


def _coerce_spec(item: BatchTargetSpec | dict[str, Any], *, project_root: Path | None) -> BatchTargetSpec:
    if isinstance(item, BatchTargetSpec):
        return item
    if isinstance(item, dict):
        return BatchTargetSpec.from_dict(item, base_dir=project_root)
    raise BatchError("batch target must be a BatchTargetSpec or dict")


def _build_target_template(
    spec: BatchTargetSpec,
    *,
    project_root: Path | None,
) -> RequestTemplate:
    payload: dict[str, Any] = {}
    if spec.request_base64 is not None or spec.request_file is not None:
        if spec.request_base64 is not None:
            payload["request_base64"] = spec.request_base64
        else:
            req_path = Path(spec.request_file or "")
            if project_root is not None and not req_path.is_absolute():
                req_path = (project_root / req_path).resolve()
            try:
                raw = req_path.read_bytes()
            except OSError as exc:
                raise TargetError("could not read request file") from exc
            if len(raw) > config.MAX_HTTP_REQUEST_BYTES:
                raise TargetError("request file exceeds 32 KiB limit")
            payload["request_base64"] = base64.b64encode(raw).decode("ascii")
        if spec.request_scheme is not None:
            payload["request_scheme"] = spec.request_scheme
        if spec.include_request_credentials:
            payload["include_request_credentials"] = True
        if spec.csrf_field is not None:
            payload["csrf_field"] = spec.csrf_field
        if spec.csrf_rotate:
            payload["csrf_rotate"] = True
    else:
        payload["url"] = spec.url
        if spec.method is not None:
            payload["method"] = spec.method
        if spec.content_type is not None:
            payload["content_type"] = spec.content_type
        if spec.data is not None:
            payload["data"] = spec.data
        if spec.json_data is not None:
            payload["json_data"] = spec.json_data
        if spec.headers is not None:
            payload["headers"] = spec.headers
        if spec.csrf_field is not None:
            payload["csrf_field"] = spec.csrf_field
        if spec.csrf_rotate:
            payload["csrf_rotate"] = True
    return build_template(payload)


def _normalize_params_input(raw_params: list[str] | str) -> str:
    if isinstance(raw_params, list):
        items = [str(p).strip() for p in raw_params if str(p).strip()]
        return ",".join(items)
    return str(raw_params or "").strip()


def run_batch(
    targets: Sequence[BatchTargetSpec | dict[str, Any]],
    *,
    output_dir: Path | str | None = None,
    max_total_requests: int = 2000,
    project_root: Path | str | None = None,
    cancel_event: threading.Event | None = None,
    on_progress: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run a sequential batch scan across multiple targets with per-target scope & budget caps."""
    if not targets:
        raise BatchError("batch must contain at least one target")
    max_targets = _max_batch_targets()
    if len(targets) > max_targets:
        raise BatchError(f"batch exceeds maximum of {max_targets} targets")

    hard_cap = _max_batch_total_requests()
    try:
        total_budget = int(max_total_requests)
    except (TypeError, ValueError) as exc:
        raise BatchError("max_total_requests must be an integer") from exc
    if not (1 <= total_budget <= hard_cap):
        raise BatchError(f"max_total_requests must be between 1 and {hard_cap}")

    root_path = Path(project_root).resolve() if project_root else None
    specs = [_coerce_spec(t, project_root=root_path) for t in targets]

    out_dir = Path(output_dir) if output_dir else config.OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    batch_id = uuid.uuid4().hex[:10]
    started_at = datetime.now(timezone.utc).isoformat()
    requests_used = 0
    cancelled = False
    target_results: list[dict[str, Any]] = []
    all_secrets: list[str] = []

    def _emit(payload: dict[str, Any]) -> None:
        if on_progress is not None:
            try:
                on_progress(payload)
            except Exception:
                log.debug("batch on_progress callback raised", exc_info=True)

    for idx, spec in enumerate(specs, start=1):
        default_label = (
            spec.label
            or spec.url
            or (Path(spec.request_file).name if spec.request_file else f"target_{idx}")
        )
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            entry = {
                "index": idx,
                "label": scrub(default_label, ()),
                "target_url": scrub(spec.url, ()),
                "method": (spec.method or "GET").upper(),
                "status": "cancelled",
                "overall_status": "not_tested",
                "requests_sent": 0,
                "budget_hit": False,
                "report_json": None,
                "report_csv": None,
                "summaries": [],
                "error": "batch cancelled",
            }
            target_results.append(entry)
            _emit({
                "batch_id": batch_id,
                "index": idx,
                "total": len(specs),
                "target": entry,
                "requests_used": requests_used,
                "max_total_requests": total_budget,
            })
            continue

        remaining_budget = total_budget - requests_used
        if remaining_budget <= 0:
            entry = {
                "index": idx,
                "label": scrub(default_label, ()),
                "target_url": scrub(spec.url, ()),
                "method": (spec.method or "GET").upper(),
                "status": "skipped",
                "overall_status": "not_tested",
                "requests_sent": 0,
                "budget_hit": True,
                "report_json": None,
                "report_csv": None,
                "summaries": [],
                "error": "batch total request budget exhausted",
            }
            target_results.append(entry)
            _emit({
                "batch_id": batch_id,
                "index": idx,
                "total": len(specs),
                "target": entry,
                "requests_used": requests_used,
                "max_total_requests": total_budget,
            })
            continue

        template: RequestTemplate | None = None
        secrets: tuple[str, ...] = ()
        try:
            if spec.dbms not in config.PAYLOAD_PROFILES:
                raise TargetError("unsupported dbms profile")
            if spec.context not in config.PAYLOAD_CONTEXTS:
                raise TargetError("unsupported payload context")
            template = _build_target_template(spec, project_root=root_path)
            secrets = template.sensitive_values
            if not template.url:
                raise TargetError("target URL is required")
            params_text = _normalize_params_input(spec.params)
            if not params_text:
                raise TargetError("params allowlist is required")
            points = normalize_points(params_text, spec.location)
            validate_template_for_points(template.url, points, template)
            scope.validate_url(template.url)
            reflect_values = [template.original_value(p) for p in points]
            reflect_values = [v for v in reflect_values if v]
            template.seed_points(points)
            allowlist = [p.label for p in points]

            custom_payloads: list[str] = []
            if spec.payload_file:
                custom_payloads = load_payload_file(spec.payload_file)
            elif spec.custom_payloads:
                custom_payloads = normalize_custom_payloads(spec.custom_payloads)

            cookie_pairs: list[tuple[str, str]] | None = None
            if spec.cookie_string and spec.cookie_string.strip():
                cookie_pairs = _parse_cookie_string(spec.cookie_string)
                extra_secrets = [v for _, v in cookie_pairs if v]
                if extra_secrets:
                    secrets = tuple(dict.fromkeys((*secrets, *extra_secrets)))
                    template.sensitive_values = secrets
            all_secrets.extend(secrets)
        except (scope.ScopeError, parser.ParserError, TargetError, PayloadError, ValueError, OSError) as exc:
            target_url = template.url if template is not None else spec.url
            all_secrets.extend(secrets)
            entry = {
                "index": idx,
                "label": scrub(spec.label or target_url or default_label, secrets),
                "target_url": scrub(target_url, secrets),
                "method": template.method if template is not None else (spec.method or "GET").upper(),
                "status": "rejected",
                "overall_status": "not_tested",
                "requests_sent": 0,
                "budget_hit": False,
                "report_json": None,
                "report_csv": None,
                "summaries": [],
                "error": scrub(str(exc), secrets),
            }
            target_results.append(entry)
            _emit({
                "batch_id": batch_id,
                "index": idx,
                "total": len(specs),
                "target": entry,
                "requests_used": requests_used,
                "max_total_requests": total_budget,
            })
            continue

        per_target_budget = (
            min(max(1, int(spec.max_requests)), remaining_budget)
            if spec.max_requests is not None
            else min(config.MAX_REQUESTS_PER_SCAN, remaining_budget)
        )
        requester: _CancellableRequester | None = None
        completed_phases: list[str] = []
        budget_hit = False
        try:
            requester = _CancellableRequester(
                cookie_file=spec.cookie_file,
                cookie_pairs=cookie_pairs,
                timeout=spec.timeout,
                delay=spec.delay,
                budget=per_target_budget,
                cancel_event=cancel_event,
            )
            requester.sensitive_values = template.sensitive_values

            if template.csrf_field:
                template.fetch_csrf_token(requester)
                completed_phases.append("csrf")

            baseline = baseline_mod.collect(
                template.url, requester, reflect_values=reflect_values, template=template
            )
            completed_phases.append("baseline")

            all_observations = []
            if not spec.dry_run:
                checks = (
                    (error_check, "error", {}),
                    (probe_check, "probe", {}),
                    (custom_check, "custom", {"payloads": custom_payloads}),
                    (boolean_check, "boolean", {}),
                    (union_check, "union", {}),
                    (timing_check, "timing", {}),
                )
                for parameter in allowlist:
                    for module, label, extra in checks:
                        if label == "custom" and not custom_payloads:
                            continue
                        try:
                            obs = module.run(
                                template.url,
                                parameter,
                                allowlist,
                                baseline,
                                requester,
                                template=template,
                                profile=spec.dbms,
                                context=spec.context,
                                **extra,
                            )
                            all_observations.extend(obs)
                            if label not in completed_phases:
                                completed_phases.append(label)
                        except BudgetExhausted as exc:
                            budget_hit = True
                            partial = getattr(exc, "partial", None) or []
                            if partial:
                                all_observations.extend(partial)
                            break
                    if budget_hit:
                        break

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
                and (s.evidence_summary or {})["waf"].get("detected")
                for s in summaries
            )
            scan_meta = {
                "target_url": template.url,
                "method": template.method,
                "content_type": template.content_type,
                "dbms": spec.dbms,
                "context": spec.context,
                "requests_sent": requester.stats.sent,
                "request_budget": requester.budget,
                "budget_hit": budget_hit,
                "completed_phases": completed_phases,
                "waf_suspected": waf_suspected,
                "batch_id": batch_id,
            }
            json_path, csv_path = report_mod.write(
                baseline,
                summaries,
                output_dir=out_dir,
                sensitive_values=template.sensitive_values,
                scan_meta=scan_meta,
            )
            sent = requester.stats.sent
            requests_used += sent
            entry = {
                "index": idx,
                "label": scrub(spec.label or template.url, secrets),
                "target_url": scrub(template.url, secrets),
                "method": template.method,
                "status": "completed",
                "overall_status": _overall_status(summaries),
                "requests_sent": sent,
                "budget_hit": budget_hit,
                "report_json": json_path.name,
                "report_csv": csv_path.name,
                "summaries": [
                    {"parameter": scrub(s.parameter, secrets), "status": s.status}
                    for s in summaries
                ],
                "error": None,
            }
        except _BatchCancelled:
            cancelled = True
            sent = requester.stats.sent if requester is not None else 0
            requests_used += sent
            entry = {
                "index": idx,
                "label": scrub(spec.label or template.url, secrets),
                "target_url": scrub(template.url, secrets),
                "method": template.method,
                "status": "cancelled",
                "overall_status": "not_tested",
                "requests_sent": sent,
                "budget_hit": False,
                "report_json": None,
                "report_csv": None,
                "summaries": [],
                "error": "batch cancelled",
            }
        except Exception as exc:
            sent = requester.stats.sent if requester is not None else 0
            requests_used += sent
            entry = {
                "index": idx,
                "label": scrub(spec.label or template.url, secrets),
                "target_url": scrub(template.url, secrets),
                "method": template.method,
                "status": "failed",
                "overall_status": "not_tested",
                "requests_sent": sent,
                "budget_hit": budget_hit,
                "report_json": None,
                "report_csv": None,
                "summaries": [],
                "error": scrub(str(exc), secrets),
            }
        finally:
            if requester is not None:
                requester.session.close()

        target_results.append(entry)
        _emit({
            "batch_id": batch_id,
            "index": idx,
            "total": len(specs),
            "target": entry,
            "requests_used": requests_used,
            "max_total_requests": total_budget,
        })

    finished_at = datetime.now(timezone.utc).isoformat()
    batch_result: dict[str, Any] = {
        "batch_id": batch_id,
        "generated_at": finished_at,
        "started_at": started_at,
        "finished_at": finished_at,
        "state": "cancelled" if cancelled else "completed",
        "total_targets": len(specs),
        "completed_targets": sum(1 for r in target_results if r["status"] == "completed"),
        "rejected_targets": sum(1 for r in target_results if r["status"] == "rejected"),
        "failed_targets": sum(1 for r in target_results if r["status"] == "failed"),
        "skipped_targets": sum(1 for r in target_results if r["status"] == "skipped"),
        "cancelled_targets": sum(1 for r in target_results if r["status"] == "cancelled"),
        "requests_used": requests_used,
        "max_total_requests": total_budget,
        "targets": target_results,
    }
    batch_report_path = report_mod.write_batch(
        batch_result,
        output_dir=out_dir,
        sensitive_values=tuple(dict.fromkeys(all_secrets)),
    )
    batch_result["batch_report"] = batch_report_path.name
    batch_result["batch_report_path"] = str(batch_report_path)
    return batch_result
