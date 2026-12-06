"""Xuất JSON/CSV theo timestamp, chống formula injection, che header nhạy cảm."""

from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import config
from core.models import BaselineResult, CheckObservation, DetectionSummary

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


def _serialize_observation(obs: CheckObservation) -> dict:
    resp = obs.response
    return {
        "test_id": obs.test_id,
        "parameter": obs.parameter,
        "technique": obs.technique,
        "timestamp": obs.timestamp,
        "iteration": obs.iteration,
        "response": {
            "url": resp.url,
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


def write(
    baseline: BaselineResult,
    summaries: list[DetectionSummary],
    output_dir: Path | str | None = None,
) -> tuple[Path, Path]:
    out_dir = Path(output_dir) if output_dir else config.OUTPUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = out_dir / f"scan_{ts}.json"
    csv_path = out_dir / f"scan_{ts}.csv"

    payload = {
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

    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, default=str)

    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            [
                "timestamp",
                "parameter",
                "status",
                "test_id",
                "technique",
                "iteration",
                "status_code",
                "response_length",
                "response_time",
                "notes",
            ]
        )
        for s in summaries:
            notes = _defuse("; ".join(s.confidence_notes))
            if not s.observations:
                writer.writerow(
                    ["", _defuse(s.parameter), s.status, "", "", "", "", "", "", notes]
                )
                continue
            for obs in s.observations:
                writer.writerow(
                    [
                        obs.timestamp,
                        _defuse(s.parameter),
                        s.status,
                        obs.test_id,
                        obs.technique,
                        obs.iteration,
                        obs.response.status_code
                        if obs.response.status_code is not None
                        else "",
                        obs.response.response_length,
                        f"{obs.response.response_time:.4f}",
                        notes,
                    ]
                )

    return json_path, csv_path