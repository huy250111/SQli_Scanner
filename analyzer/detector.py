"""Phân tích đa tín hiệu có đối chứng baseline, hệ 5 trạng thái."""

from __future__ import annotations

import html
import re
import statistics
from difflib import SequenceMatcher

import config
from analyzer import normalizer
from core.models import BaselineResult, CheckObservation, DetectionSummary


def _sim(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def _norm_obs(obs: CheckObservation) -> str:
    payload = obs.evidence.get("payload", "")
    return normalizer.normalize(obs.response.body, [payload] if payload else [])


def _detect_dbms(bodies: list[str]) -> set[str]:
    found: set[str] = set()
    for body in bodies:
        for dbms, pats in config.SQL_ERROR_PATTERNS.items():
            for pat in pats:
                if re.search(pat, body or "", re.IGNORECASE):
                    found.add(dbms)
                    break
    return found


def _extract_excerpt(body: str, start: int, end: int, max_len: int = 380) -> str:
    """Trích đoạn ngắn quanh vị trí khớp trong HTTP response (không lưu toàn bộ HTML)."""
    if not body:
        return ""
    line_start = body.rfind("\n", 0, start)
    line_start = 0 if line_start == -1 else line_start + 1
    line_end = body.find("\n", end)
    line_end = len(body) if line_end == -1 else line_end
    segment = body[line_start:line_end].strip()
    if len(segment) > max_len:
        win_start = max(0, start - 90)
        win_end = min(len(body), end + 230)
        segment = body[win_start:win_end].strip()
        if win_start > 0:
            segment = "..." + segment
        if win_end < len(body):
            segment = segment + "..."
    return re.sub(r"\s+", " ", segment).strip()


def _find_new_errors(
    baseline: BaselineResult, error_obs: list[CheckObservation]
) -> dict[str, list[str]]:
    baseline_dbms = _detect_dbms(baseline.normalized_bodies)
    new: dict[str, list[str]] = {}
    for obs in error_obs:
        body = obs.response.body or ""
        for dbms, pats in config.SQL_ERROR_PATTERNS.items():
            if dbms in baseline_dbms:
                continue
            for pat in pats:
                m = re.search(pat, body, re.IGNORECASE)
                if m:
                    new.setdefault(dbms, []).append(obs.test_id)
                    obs.evidence["matched_dbms"] = dbms
                    obs.evidence["response_excerpt"] = _extract_excerpt(
                        body, m.start(), m.end()
                    )
                    break
    return new


def _boolean_signal(
    baseline: BaselineResult, boolean_obs: list[CheckObservation]
) -> dict | None:
    rounds: dict[tuple[str, int], dict[str, CheckObservation]] = {}
    for obs in boolean_obs:
        case_id = obs.evidence.get("case", obs.test_id)
        rnd = int(obs.evidence.get("round", obs.iteration))
        branch = obs.evidence.get("branch", "")
        rounds.setdefault((case_id, rnd), {})[branch] = obs

    consistent = 0
    total = 0
    for (_case, _rnd), pair in rounds.items():
        if "true" not in pair or "false" not in pair:
            continue
        total += 1
        t = _norm_obs(pair["true"])
        f = _norm_obs(pair["false"])
        sim_t = max((_sim(t, b) for b in baseline.normalized_bodies), default=0.0)
        sim_f = max((_sim(f, b) for b in baseline.normalized_bodies), default=0.0)
        if (
            sim_t >= config.SIMILARITY_HIGH_THRESHOLD
            and sim_f < config.SIMILARITY_LOW_THRESHOLD
        ):
            consistent += 1
            pair["true"].evidence["sim_to_baseline"] = round(sim_t, 4)
            pair["false"].evidence["sim_to_baseline"] = round(sim_f, 4)
        elif (
            sim_f >= config.SIMILARITY_HIGH_THRESHOLD
            and sim_t < config.SIMILARITY_LOW_THRESHOLD
        ):
            consistent += 1
            pair["true"].evidence["sim_to_baseline"] = round(sim_t, 4)
            pair["false"].evidence["sim_to_baseline"] = round(sim_f, 4)

    if total == 0:
        return None
    return {
        "total_rounds": total,
        "consistent": consistent,
        "ratio": consistent / total,
    }


def _union_signal(union_obs: list[CheckObservation]) -> dict | None:
    hits: list[str] = []
    for obs in union_obs:
        canary = obs.evidence.get("canary", "")
        payload = obs.evidence.get("payload", "")
        if not canary:
            continue
        body = obs.response.body or ""
        stripped = body
        if payload:
            stripped = stripped.replace(payload, "")
            stripped = stripped.replace(html.escape(payload), "")
        pos = stripped.find(canary)
        if pos != -1:
            hits.append(obs.test_id)
            obs.evidence["response_excerpt"] = _extract_excerpt(
                stripped, pos, pos + len(canary)
            )
    if not hits:
        return None
    counts: list[int] = []
    for tid in hits:
        try:
            counts.append(int(tid.split("_")[-1]))
        except (ValueError, IndexError):
            pass
    return {
        "hits": hits,
        "column_counts": sorted(counts),
        "count": len(hits),
        "boundary_consistent": len(counts) <= 3,
    }


def _timing_signal(
    baseline: BaselineResult, timing_obs: list[CheckObservation]
) -> dict | None:
    if not timing_obs:
        return None
    groups: dict[str, list[CheckObservation]] = {}
    for obs in timing_obs:
        groups.setdefault(obs.test_id, []).append(obs)

    noise_floor = max(baseline.mad_time, 0.001)
    threshold = (
        baseline.median_time
        + config.TIMING_MAD_MULT * noise_floor
        + config.TIMING_DELTA_THRESHOLD
    )
    per_case: dict[str, dict] = {}
    any_unusual = False
    for tid, obs_list in groups.items():
        times = [o.response.response_time for o in obs_list if o.response.ok]
        if not times:
            continue
        med = statistics.median(times)
        unusual = med > threshold
        any_unusual = any_unusual or unusual
        per_case[tid] = {
            "median_time": med,
            "baseline_median": baseline.median_time,
            "delta": med - baseline.median_time,
            "unusual": unusual,
            "samples": len(times),
        }
    if not any_unusual:
        return None
    return {
        "per_case": per_case,
        "threshold": threshold,
        "note": "latency change observed; V1 will not conclude time-based SQLi",
    }


def analyze(
    parameter: str,
    baseline: BaselineResult,
    observations: list[CheckObservation],
) -> DetectionSummary:
    if not observations:
        return DetectionSummary(
            parameter=parameter,
            status="not_tested",
            confidence_notes=["no observations collected"],
        )

    by_tech: dict[str, list[CheckObservation]] = {}
    for obs in observations:
        by_tech.setdefault(obs.technique, []).append(obs)

    new_errors = _find_new_errors(baseline, by_tech.get("error", []))

    if not baseline.is_stable:
        if new_errors:
            return DetectionSummary(
                parameter=parameter,
                status="potential",
                confidence_notes=[
                    "baseline unstable; new SQL error pattern(s) detected: "
                    + ", ".join(sorted(new_errors))
                ],
                observations=observations,
                evidence_summary={"new_errors": new_errors},
            )
        return DetectionSummary(
            parameter=parameter,
            status="inconclusive",
            confidence_notes=["baseline unstable; comparison unreliable"],
            observations=observations,
        )

    boolean_signal = _boolean_signal(baseline, by_tech.get("boolean", []))
    union_signal = _union_signal(by_tech.get("union", []))
    timing_signal = _timing_signal(baseline, by_tech.get("timing", []))

    likely_reasons: list[str] = []
    for dbms, tids in new_errors.items():
        if len(tids) >= 2:
            likely_reasons.append(
                f"new {dbms} error across {len(tids)} test case(s)"
            )
    if (
        boolean_signal
        and boolean_signal["ratio"] >= 1.0
        and boolean_signal["total_rounds"] >= 2
    ):
        likely_reasons.append(
            f"boolean diff consistent across {boolean_signal['total_rounds']} round(s)"
        )
    if (
        union_signal
        and union_signal["count"] >= 1
        and union_signal["boundary_consistent"]
    ):
        likely_reasons.append(
            f"union canary surfaced for column(s) {union_signal['column_counts']}"
        )

    if likely_reasons:
        return DetectionSummary(
            parameter=parameter,
            status="likely",
            confidence_notes=likely_reasons + ["manual verification required"],
            observations=observations,
            evidence_summary={
                "new_errors": new_errors,
                "boolean": boolean_signal,
                "union": union_signal,
                "timing": timing_signal,
            },
        )

    potential_reasons: list[str] = []
    for dbms, tids in new_errors.items():
        potential_reasons.append(
            f"new {dbms} error in {len(tids)} test case(s)"
        )
    if boolean_signal and boolean_signal["consistent"] >= 1:
        potential_reasons.append(
            f"boolean diff in {boolean_signal['consistent']}/"
            f"{boolean_signal['total_rounds']} round(s)"
        )
    if union_signal and union_signal["count"] >= 1:
        potential_reasons.append(
            f"union canary hit {union_signal['count']} payload(s) "
            f"(boundary consistent: {union_signal['boundary_consistent']})"
        )
    if timing_signal:
        potential_reasons.append(
            "unusual latency on one or more timing cases (monitoring only)"
        )

    if potential_reasons:
        return DetectionSummary(
            parameter=parameter,
            status="potential",
            confidence_notes=potential_reasons,
            observations=observations,
            evidence_summary={
                "new_errors": new_errors,
                "boolean": boolean_signal,
                "union": union_signal,
                "timing": timing_signal,
            },
        )

    return DetectionSummary(
        parameter=parameter,
        status="not_detected",
        confidence_notes=["no significant differences from baseline"],
        observations=observations,
    )