"""Xuất JSON/CSV theo timestamp, chống formula injection, che header nhạy cảm."""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config
from core.models import BaselineResult, CheckObservation, DetectionSummary
from core.redaction import scrub

_STATUSES = frozenset({"not_tested", "inconclusive", "not_detected", "potential", "likely"})
_TECHNIQUES = frozenset({"error", "probe", "custom", "boolean", "union", "timing"})
_PHASES = frozenset({"csrf", "baseline", "error", "probe", "custom", "boolean", "union", "timing", "done"})
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_BATCH_STATES = frozenset({"completed", "cancelled", "failed", "running", "idle"})
_BATCH_TARGET_STATUSES = frozenset({"completed", "rejected", "failed", "cancelled", "skipped"})
_GENERATED_TIMESTAMP_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})"
)
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")


def _defuse(value: str) -> str:
    if not isinstance(value, str):
        value = str(value)
    if value and value[0] in _FORMULA_PREFIXES:
        return "'" + value
    return value


def _redact(headers: dict[str, str]) -> dict[str, str]:
    redacted = {h.lower() for h in config.REDACT_HEADERS}
    return {
        k: ("***REDACTED***" if k.lower() in redacted else v)
        for k, v in headers.items()
    }


def _body_hash(body: str) -> str:
    return hashlib.sha256((body or "").encode("utf-8", "replace")).hexdigest()


def _obs_location(obs: CheckObservation) -> str:
    loc = (obs.evidence or {}).get("location")
    if loc:
        return str(loc)
    if ":" in obs.parameter:
        prefix = obs.parameter.split(":", 1)[0]
        if prefix in config.INJECTION_LOCATIONS:
            return prefix
    return "query"


def _serialize_observation(obs: CheckObservation) -> dict:
    resp = obs.response
    return {
        "test_id": obs.test_id,
        "parameter": obs.parameter,
        "technique": obs.technique,
        "timestamp": obs.timestamp,
        "iteration": obs.iteration,
        "location": _obs_location(obs),
        "context": str((obs.evidence or {}).get("context") or "auto"),
        "response": {
            "url": resp.url,
            "method": resp.method,
            "status_code": resp.status_code,
            "response_length": resp.response_length,
            "response_time": resp.response_time,
            "redirect_location": resp.redirect_location,
            "attempt": resp.attempt,
            "error": resp.error,
            "headers": _redact(resp.headers),
            "body_hash": _body_hash(resp.body),
        },
        "baseline_reference": obs.baseline_reference,
        "evidence": obs.evidence,
    }


def _normalize_scan_meta(scan_meta: Mapping[str, Any]) -> dict[str, Any]:
    raw_method = str(scan_meta.get("method") or "GET").upper()
    raw_ct = str(scan_meta.get("content_type") or "form").lower()
    raw_dbms = str(scan_meta.get("dbms") or "auto").lower()
    raw_context = str(scan_meta.get("context") or "auto").lower()
    raw_phases = scan_meta.get("completed_phases") or []
    phases = [
        str(p) for p in raw_phases
        if isinstance(p, str) and p in _PHASES
    ] if isinstance(raw_phases, (list, tuple)) else []
    raw_batch_id = scan_meta.get("batch_id")
    batch_id = str(raw_batch_id) if raw_batch_id is not None and str(raw_batch_id).strip() else None
    try:
        requests_sent = max(0, int(scan_meta.get("requests_sent") or 0))
    except (TypeError, ValueError):
        requests_sent = 0
    try:
        request_budget = max(0, int(scan_meta.get("request_budget") or 0))
    except (TypeError, ValueError):
        request_budget = 0
    return {
        "target_url": str(scan_meta.get("target_url") or ""),
        "method": raw_method if raw_method in config.ALLOWED_METHODS else "GET",
        "content_type": raw_ct if raw_ct in config.POST_CONTENT_TYPES else "form",
        "dbms": raw_dbms if raw_dbms in config.PAYLOAD_PROFILES else "auto",
        "context": raw_context if raw_context in config.PAYLOAD_CONTEXTS else "auto",
        "requests_sent": requests_sent,
        "request_budget": request_budget,
        "budget_hit": bool(scan_meta.get("budget_hit", False)),
        "completed_phases": phases,
        "waf_suspected": bool(scan_meta.get("waf_suspected", False)),
        "batch_id": batch_id,
    }


def _restore_meta_enums(source_meta: dict[str, Any], scrubbed_meta: dict[str, Any]) -> None:
    scrubbed_meta["method"] = (
        source_meta["method"] if source_meta["method"] in config.ALLOWED_METHODS else "GET"
    )
    scrubbed_meta["content_type"] = (
        source_meta["content_type"] if source_meta["content_type"] in config.POST_CONTENT_TYPES else "form"
    )
    scrubbed_meta["dbms"] = (
        source_meta["dbms"] if source_meta["dbms"] in config.PAYLOAD_PROFILES else "auto"
    )
    scrubbed_meta["context"] = (
        source_meta["context"] if source_meta["context"] in config.PAYLOAD_CONTEXTS else "auto"
    )
    scrubbed_meta["requests_sent"] = source_meta["requests_sent"]
    scrubbed_meta["request_budget"] = source_meta["request_budget"]
    scrubbed_meta["budget_hit"] = source_meta["budget_hit"]
    scrubbed_meta["completed_phases"] = [
        p for p in source_meta["completed_phases"] if p in _PHASES
    ]
    scrubbed_meta["waf_suspected"] = source_meta["waf_suspected"]
    batch_id = source_meta["batch_id"]
    if batch_id is None:
        scrubbed_meta["batch_id"] = None
    elif isinstance(batch_id, str) and _SAFE_ID_RE.fullmatch(batch_id):
        scrubbed_meta["batch_id"] = batch_id


def write(
    baseline: BaselineResult,
    summaries: list[DetectionSummary],
    output_dir: Path | str | None = None,
    *,
    sensitive_values: tuple[str, ...] = (),
    scan_meta: dict[str, Any] | None = None,
) -> tuple[Path, Path]:
    out_dir = Path(output_dir) if output_dir else config.OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    base_ts = now.strftime("%Y%m%d_%H%M%S") + f"_{now.microsecond // 1000:03d}"
    ts = base_ts
    suffix = 1
    while (out_dir / f"scan_{ts}.json").exists() or (
        out_dir / f"scan_{ts}.csv"
    ).exists():
        ts = f"{base_ts}_{suffix:03d}"
        suffix += 1
    json_path = out_dir / f"scan_{ts}.json"
    csv_path = out_dir / f"scan_{ts}.csv"

    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline": {
            "median_time": baseline.median_time,
            "mad_time": baseline.mad_time,
            "max_time": baseline.max_time,
            "median_response_length": baseline.median_response_length,
            "status_codes": sorted(baseline.status_codes),
            "similarity_scores": baseline.similarity_scores,
            "is_dynamic": baseline.is_dynamic,
            "is_stable": baseline.is_stable,
        },
        "summaries": [
            {
                "parameter": s.parameter,
                "status": s.status,
                "confidence_notes": s.confidence_notes,
                "evidence_summary": s.evidence_summary,
                "observations": [_serialize_observation(o) for o in s.observations],
            }
            for s in summaries
        ],
    }
    if scan_meta is not None:
        payload["meta"] = _normalize_scan_meta(scan_meta)

    sanitized = scrub(payload, sensitive_values)
    # Preserve schema enums and generated metadata even when a credential happens
    # to equal a word such as "likely". Never exempt free-form evidence/errors.
    sanitized["generated_at"] = payload["generated_at"]
    if "meta" in payload and isinstance(sanitized.get("meta"), dict):
        _restore_meta_enums(payload["meta"], sanitized["meta"])
    for source, result in zip(payload["summaries"], sanitized["summaries"]):
        status = source["status"]
        result["status"] = status if status in _STATUSES else "not_tested"
        for original, observation in zip(source["observations"], result["observations"]):
            for key, allowed, fallback in (
                ("technique", _TECHNIQUES, "unknown"),
                ("location", config.INJECTION_LOCATIONS, "query"),
                ("context", config.PAYLOAD_CONTEXTS, "auto"),
            ):
                value = original[key]
                observation[key] = value if value in allowed else fallback
            method = original["response"]["method"]
            observation["response"]["method"] = method if method in config.ALLOWED_METHODS else "GET"
            observation["response"]["body_hash"] = original["response"]["body_hash"]
            timestamp = original["timestamp"]
            if isinstance(timestamp, str) and _GENERATED_TIMESTAMP_RE.fullmatch(timestamp):
                observation["timestamp"] = timestamp
    payload = sanitized

    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)

    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "timestamp",
                "parameter",
                "status",
                "method",
                "location",
                "context",
                "test_id",
                "technique",
                "iteration",
                "status_code",
                "response_length",
                "response_time",
                "notes",
            ]
        )
        for summary in payload["summaries"]:
            notes = "; ".join(summary["confidence_notes"])
            observations = summary["observations"] or [None]
            for obs in observations:
                response = obs["response"] if obs else {}
                row = [
                    obs["timestamp"] if obs else "",
                    summary["parameter"],
                    summary["status"],
                    response.get("method", ""),
                    obs["location"] if obs else "",
                    obs["context"] if obs else "",
                    obs["test_id"] if obs else "",
                    obs["technique"] if obs else "",
                    obs["iteration"] if obs else "",
                    response.get("status_code") if response.get("status_code") is not None else "",
                    response.get("response_length", ""),
                    f"{response['response_time']:.4f}" if obs else "",
                    notes,
                ]
                writer.writerow([_defuse(cell) for cell in row])

    return json_path, csv_path


def write_batch(
    batch_result: dict[str, Any],
    output_dir: Path | str | None = None,
    *,
    sensitive_values: tuple[str, ...] = (),
) -> Path:
    """Write a timestamped batch summary report (batch_<ts>.json)."""
    out_dir = Path(output_dir) if output_dir else config.OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    base_ts = now.strftime("%Y%m%d_%H%M%S") + f"_{now.microsecond // 1000:03d}"
    ts = base_ts
    suffix = 1
    while (out_dir / f"batch_{ts}.json").exists():
        ts = f"{base_ts}_{suffix:03d}"
        suffix += 1
    json_path = out_dir / f"batch_{ts}.json"

    source = dict(batch_result)
    source.setdefault("generated_at", datetime.now(timezone.utc).isoformat())
    sanitized = scrub(source, sensitive_values)

    for ts_key in ("generated_at", "started_at", "finished_at"):
        val = source.get(ts_key)
        if isinstance(val, str) and _GENERATED_TIMESTAMP_RE.fullmatch(val):
            sanitized[ts_key] = val
    batch_id = source.get("batch_id")
    if isinstance(batch_id, str) and _SAFE_ID_RE.fullmatch(batch_id):
        sanitized["batch_id"] = batch_id
    state = source.get("state")
    if isinstance(state, str) and state in _BATCH_STATES:
        sanitized["state"] = state
    if isinstance(source.get("targets"), list) and isinstance(sanitized.get("targets"), list):
        for orig_t, scrub_t in zip(source["targets"], sanitized["targets"]):
            if not isinstance(orig_t, dict) or not isinstance(scrub_t, dict):
                continue
            t_status = orig_t.get("status")
            if isinstance(t_status, str) and t_status in _BATCH_TARGET_STATUSES:
                scrub_t["status"] = t_status
            overall = orig_t.get("overall_status")
            if isinstance(overall, str) and overall in _STATUSES:
                scrub_t["overall_status"] = overall
            method = orig_t.get("method")
            if isinstance(method, str) and method in config.ALLOWED_METHODS:
                scrub_t["method"] = method
            for fname_key in ("report_json", "report_csv"):
                fname = orig_t.get(fname_key)
                if isinstance(fname, str) and _SAFE_ID_RE.fullmatch(fname):
                    scrub_t[fname_key] = fname

    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(sanitized, fh, indent=2, default=str)
    return json_path
