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
        if not body:
            continue
        payload = obs.evidence.get("payload", "")
        norm_body = normalizer.normalize(body, [payload] if payload else [])
        for dbms, pats in config.SQL_ERROR_PATTERNS.items():
            if dbms in baseline_dbms:
                continue
            for pat in pats:
                m = re.search(pat, norm_body, re.IGNORECASE)
                if not m:
                    continue
                raw_m = re.search(pat, body, re.IGNORECASE)
                excerpt_src = body if raw_m else norm_body
                acc = raw_m or m
                tids = new.setdefault(dbms, [])
                if obs.test_id not in tids:
                    tids.append(obs.test_id)
                obs.evidence["matched_dbms"] = dbms
                obs.evidence["response_excerpt"] = _extract_excerpt(
                    excerpt_src, acc.start(), acc.end()
                )
                break
    return new


def _text_len(normalized_body: str) -> int:
    return len(normalizer.text_content(normalized_body))


def _boolean_signal(
    baseline: BaselineResult, boolean_obs: list[CheckObservation]
) -> dict | None:
    rounds: dict[tuple[str, int], dict[str, CheckObservation]] = {}
    for obs in boolean_obs:
        case_id = obs.evidence.get("case", obs.test_id)
        rnd = int(obs.evidence.get("round", obs.iteration))
        branch = obs.evidence.get("branch", "")
        rounds.setdefault((case_id, rnd), {})[branch] = obs

    baseline_text_lens = [_text_len(b) for b in baseline.normalized_bodies]
    base_text_len = (
        statistics.median(baseline_text_lens) if baseline_text_lens else 0.0
    )
    min_text_delta = max(16, int(0.05 * max(base_text_len, 1.0)))
    min_len_margin = max(8, int(0.02 * max(base_text_len, 1.0)))

    per_case: dict[str, dict] = {}
    for (case_id, rnd), pair in sorted(rounds.items()):
        if "true" not in pair or "false" not in pair:
            continue
        t_obs = pair["true"]
        f_obs = pair["false"]
        if not t_obs.response.ok or not f_obs.response.ok:
            continue
        t = _norm_obs(t_obs)
        f = _norm_obs(f_obs)
        sim_t = max((_sim(t, b) for b in baseline.normalized_bodies), default=0.0)
        sim_f = max((_sim(f, b) for b in baseline.normalized_bodies), default=0.0)

        basis: list[str] = []
        consistent = False
        if (
            sim_t >= config.SIMILARITY_HIGH_THRESHOLD
            and sim_f < config.SIMILARITY_LOW_THRESHOLD
        ) or (
            sim_f >= config.SIMILARITY_HIGH_THRESHOLD
            and sim_t < config.SIMILARITY_LOW_THRESHOLD
        ):
            consistent = True
            basis.append("similarity")

        # Tín hiệu mã HTTP: một nhánh khớp baseline, nhánh còn lại lệch khỏi baseline.
        t_status_ok = t_obs.response.status_code in baseline.status_codes
        f_status_ok = f_obs.response.status_code in baseline.status_codes
        if t_status_ok != f_status_ok:
            consistent = True
            basis.append("status")

        # Tín hiệu độ dài văn bản hiển thị (text_content), chỉ khi cả hai nhánh cùng HTTP.
        t_len = _text_len(t)
        f_len = _text_len(f)
        if (
            t_obs.response.status_code == f_obs.response.status_code
            and abs(t_len - f_len) >= min_text_delta
        ):
            d_t = abs(t_len - base_text_len)
            d_f = abs(f_len - base_text_len)
            if abs(d_t - d_f) >= min_len_margin:
                consistent = True
                basis.append("text_content_length")

        case_entry = per_case.setdefault(
            case_id, {"total_rounds": 0, "consistent": 0, "ratio": 0.0}
        )
        case_entry["total_rounds"] += 1
        if consistent:
            case_entry["consistent"] += 1
            t_obs.evidence["sim_to_baseline"] = round(sim_t, 4)
            f_obs.evidence["sim_to_baseline"] = round(sim_f, 4)
            t_obs.evidence["signal_basis"] = basis
            f_obs.evidence["signal_basis"] = basis
            t_obs.evidence["text_length"] = t_len
            f_obs.evidence["text_length"] = f_len

    total = 0
    consistent_total = 0
    best_ratio = 0.0
    best_case = None
    for case_id, entry in per_case.items():
        total += entry["total_rounds"]
        consistent_total += entry["consistent"]
        if entry["total_rounds"] > 0:
            entry["ratio"] = entry["consistent"] / entry["total_rounds"]
        if entry["ratio"] > best_ratio or (
            entry["ratio"] == best_ratio
            and best_case is not None
            and entry["total_rounds"] > per_case[best_case]["total_rounds"]
        ):
            best_ratio = entry["ratio"]
            best_case = case_id

    if total == 0:
        return None
    best_case_rounds = (
        per_case[best_case]["total_rounds"] if best_case is not None else 0
    )
    return {
        "total_rounds": total,
        "consistent": consistent_total,
        # Tỷ lệ tốt nhất theo từng cặp test độc lập (không gộp chéo các ngữ cảnh).
        "ratio": best_ratio,
        "best_case": best_case,
        "best_case_rounds": best_case_rounds,
        "cases": per_case,
    }


def _union_signal(
    union_obs: list[CheckObservation],
    baseline: BaselineResult | None = None,
) -> dict | None:
    hits: list[str] = []
    baseline_bodies = [s.body or "" for s in baseline.samples] if baseline else []
    for obs in union_obs:
        canary = obs.evidence.get("canary", "")
        payload = obs.evidence.get("payload", "")
        if not canary:
            continue
        if any(canary in b for b in baseline_bodies):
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
    case_meta: dict[str, tuple[str, int]] = {}
    any_unusual = False
    for tid, obs_list in groups.items():
        times = [o.response.response_time for o in obs_list if o.response.ok]
        if not times:
            continue
        med = statistics.median(times)
        unusual = med > threshold
        any_unusual = any_unusual or unusual
        ev = obs_list[0].evidence
        engine = str(ev.get("engine") or "mysql")
        sleep_seconds = int(ev.get("sleep_seconds") or 0)
        if sleep_seconds <= 0:
            if tid.endswith("_1"):
                sleep_seconds = 1
            elif tid.endswith("_3"):
                sleep_seconds = 3
        case_meta[tid] = (engine, sleep_seconds)
        per_case[tid] = {
            "median_time": med,
            "baseline_median": baseline.median_time,
            "delta": med - baseline.median_time,
            "unusual": unusual,
            "samples": len(times),
            "engine": engine,
            "sleep_seconds": sleep_seconds,
        }

    # So sánh vi sai cặp SLEEP(1) / SLEEP(3) theo từng engine (chỉ giám sát).
    engines: dict[str, dict[int, float]] = {}
    for tid, meta in per_case.items():
        engine, sec = case_meta.get(tid, ("mysql", 0))
        if sec in (1, 3):
            engines.setdefault(engine, {})[sec] = meta["median_time"]
    differential: dict[str, dict] = {}
    for engine, secs in engines.items():
        if 1 in secs and 3 in secs:
            gap = secs[3] - secs[1]
            differential[engine] = {
                "median_sleep_1": secs[1],
                "median_sleep_3": secs[3],
                "gap": gap,
                "scaling_consistent": gap >= config.TIMING_DIFFERENTIAL_MIN_GAP,
            }
    differential_detected = any(
        item["scaling_consistent"] for item in differential.values()
    )
    if not any_unusual and not differential_detected:
        return None
    note = (
        "timing differential consistent with sleep scaling (monitoring only)"
        if differential_detected
        else "latency change observed; V1 will not conclude time-based SQLi"
    )
    return {
        "per_case": per_case,
        "threshold": threshold,
        "differential": differential,
        "differential_detected": differential_detected,
        "note": note,
    }


def _probe_signal(
    baseline: BaselineResult, probe_obs: list[CheckObservation]
) -> dict | None:
    if not probe_obs:
        return None
    errors = sum(1 for obs in probe_obs if obs.evidence.get("matched_dbms"))
    status_diffs = sum(
        1
        for obs in probe_obs
        if obs.response.status_code is not None
        and baseline.status_codes
        and obs.response.status_code not in baseline.status_codes
    )
    return {
        "count": len(probe_obs),
        "errors": errors,
        "status_diffs": status_diffs,
    }


def _waf_signal(
    baseline: BaselineResult, observations: list[CheckObservation]
) -> dict | None:
    """Nhận biết WAF/bộ lọc qua mã chặn hoặc trang chặn (không gửi thêm request)."""
    blocked: dict[int, int] = {}
    patterns: list[str] = []
    for obs in observations:
        code = obs.response.status_code
        if code in config.WAF_BLOCK_STATUS_CODES:
            blocked[code] = blocked.get(code, 0) + 1
        body = (obs.response.body or "").lower()
        if not body:
            continue
        for pat in config.WAF_BLOCK_PATTERNS:
            if re.search(pat, body):
                if pat not in patterns:
                    patterns.append(pat)
                break
    if not patterns and sum(blocked.values()) < 2:
        return None
    return {
        "detected": True,
        "blocked_status": blocked,
        "patterns": patterns,
        "note": "WAF or input filter suspected; signals may be masked",
    }


def analyze(
    parameter: str,
    baseline: BaselineResult,
    observations: list[CheckObservation],
) -> DetectionSummary:
    """Phân loại 5 trạng thái, sau đó bổ sung cảnh báo WAF nếu có."""
    summary = _decide(parameter, baseline, observations)
    waf_signal = _waf_signal(baseline, observations)
    if waf_signal:
        summary.confidence_notes = list(summary.confidence_notes) + [
            "WAF or input filter suspected: some responses were blocked "
            "(signals may be masked)"
        ]
        summary.evidence_summary = {
            **(summary.evidence_summary or {}),
            "waf": waf_signal,
        }
    return summary


def _decide(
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

    # Payload lỗi, probe auth/stacked và payload tùy chỉnh cùng dùng logic lỗi SQL mới.
    probe_obs = list(by_tech.get("probe", []))
    error_like = list(by_tech.get("error", [])) + list(by_tech.get("custom", [])) + probe_obs
    new_errors = _find_new_errors(baseline, error_like)
    probe_signal = _probe_signal(baseline, probe_obs)
    custom_ids = {o.test_id for o in by_tech.get("custom", [])}

    if not baseline.is_stable:
        if new_errors:
            ev: dict = {"new_errors": new_errors}
            if probe_signal is not None:
                ev["probe"] = probe_signal
            return DetectionSummary(
                parameter=parameter,
                status="potential",
                confidence_notes=[
                    "baseline unstable; new SQL error pattern(s) detected: "
                    + ", ".join(sorted(new_errors))
                ],
                observations=observations,
                evidence_summary=ev,
            )
        return DetectionSummary(
            parameter=parameter,
            status="inconclusive",
            confidence_notes=["baseline unstable; comparison unreliable"],
            observations=observations,
            evidence_summary={"probe": probe_signal} if probe_signal is not None else {},
        )

    boolean_signal = _boolean_signal(baseline, by_tech.get("boolean", []))
    union_signal = _union_signal(by_tech.get("union", []), baseline)
    timing_signal = _timing_signal(baseline, by_tech.get("timing", []))

    likely_reasons: list[str] = []
    for dbms, tids in new_errors.items():
        if len(tids) >= 2:
            likely_reasons.append(
                f"new {dbms} error across {len(tids)} test case(s)"
            )
    for dbms, tids in new_errors.items():
        custom_hits = [t for t in tids if t in custom_ids]
        if len(custom_hits) >= 2:
            likely_reasons.append(
                f"custom payloads triggered new {dbms} SQL error on "
                f"{len(custom_hits)} payload(s)"
            )
    if (
        boolean_signal
        and boolean_signal["ratio"] >= 1.0
        and boolean_signal["total_rounds"] >= 2
        and boolean_signal.get("best_case_rounds", 0) >= 2
    ):
        case_note = (
            f" ({boolean_signal['best_case']})"
            if boolean_signal.get("best_case")
            else ""
        )
        likely_reasons.append(
            f"boolean diff consistent across {boolean_signal.get('best_case_rounds', boolean_signal['total_rounds'])} round(s){case_note}"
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
        ev = {
            "new_errors": new_errors,
            "boolean": boolean_signal,
            "union": union_signal,
            "timing": timing_signal,
        }
        if probe_signal is not None:
            ev["probe"] = probe_signal
        return DetectionSummary(
            parameter=parameter,
            status="likely",
            confidence_notes=likely_reasons + ["manual verification required"],
            observations=observations,
            evidence_summary=ev,
        )

    potential_reasons: list[str] = []
    for dbms, tids in new_errors.items():
        potential_reasons.append(
            f"new {dbms} error in {len(tids)} test case(s)"
        )
    for dbms, tids in new_errors.items():
        custom_hits = [t for t in tids if t in custom_ids]
        if custom_hits:
            potential_reasons.append(
                f"custom payload triggered new {dbms} SQL error "
                f"({len(custom_hits)} payload(s))"
            )
    if boolean_signal and boolean_signal["consistent"] >= 1:
        best_case = boolean_signal.get("best_case") or "?"
        best = (boolean_signal.get("cases") or {}).get(best_case, {})
        potential_reasons.append(
            f"boolean diff in {best.get('consistent', 0)}/"
            f"{best.get('total_rounds', 0)} round(s) ({best_case})"
        )
    if union_signal and union_signal["count"] >= 1:
        potential_reasons.append(
            f"union canary hit {union_signal['count']} payload(s) "
            f"(boundary consistent: {union_signal['boundary_consistent']})"
        )
    if timing_signal:
        if timing_signal.get("differential_detected"):
            potential_reasons.append(
                "timing differential consistent with sleep scaling (monitoring only)"
            )
        else:
            potential_reasons.append(
                "unusual latency on one or more timing cases (monitoring only)"
            )

    if potential_reasons:
        ev = {
            "new_errors": new_errors,
            "boolean": boolean_signal,
            "union": union_signal,
            "timing": timing_signal,
        }
        if probe_signal is not None:
            ev["probe"] = probe_signal
        return DetectionSummary(
            parameter=parameter,
            status="potential",
            confidence_notes=potential_reasons,
            observations=observations,
            evidence_summary=ev,
        )

    return DetectionSummary(
        parameter=parameter,
        status="not_detected",
        confidence_notes=["no significant differences from baseline"],
        observations=observations,
        evidence_summary={"probe": probe_signal} if probe_signal is not None else {},
    )