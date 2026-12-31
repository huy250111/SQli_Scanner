"""Pure offline comparison between two JSON scan reports."""

from __future__ import annotations

from typing import Any

_STATUS_RANK: dict[str, int] = {
    "not_tested": 0,
    "not_detected": 1,
    "inconclusive": 2,
    "potential": 3,
    "likely": 4,
}


def _safe_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


def _extract_signals(summary: dict[str, Any]) -> dict[str, int]:
    """Count signal indicators per technique from evidence_summary (and fallback observations)."""
    ev = summary.get("evidence_summary")
    if not isinstance(ev, dict):
        ev = {}

    # Error signals: number of distinct test cases triggering new SQL errors
    error_count = 0
    new_errors = ev.get("new_errors")
    if isinstance(new_errors, dict):
        for tids in new_errors.values():
            if isinstance(tids, list):
                error_count += len(tids)
            elif isinstance(tids, int) and not isinstance(tids, bool):
                error_count += max(0, tids)

    # Boolean signals
    boolean_count = 0
    boolean_ev = ev.get("boolean")
    if isinstance(boolean_ev, dict) and boolean_ev:
        raw_rounds = (
            boolean_ev.get("best_case_rounds")
            or boolean_ev.get("consistent_rounds")
            or boolean_ev.get("total_rounds")
            or 1
        )
        boolean_count = int(raw_rounds) if isinstance(raw_rounds, int) and not isinstance(raw_rounds, bool) else 1

    # Union signals
    union_count = 0
    union_ev = ev.get("union")
    if isinstance(union_ev, dict) and union_ev:
        raw_count = union_ev.get("count") or 1
        union_count = int(raw_count) if isinstance(raw_count, int) and not isinstance(raw_count, bool) else 1

    # Timing signals
    timing_count = 0
    timing_ev = ev.get("timing")
    if isinstance(timing_ev, dict) and timing_ev:
        per_case = timing_ev.get("per_case")
        if isinstance(per_case, dict):
            timing_count = sum(
                1 for item in per_case.values()
                if isinstance(item, dict) and item.get("unusual")
            )
            if timing_count == 0 and timing_ev.get("differential_detected"):
                timing_count = 1
        else:
            timing_count = 1

    # Probe signals (new in v3; old reports won't have it -> 0)
    probe_count = 0
    probe_ev = ev.get("probe")
    if isinstance(probe_ev, dict) and probe_ev:
        for key in ("errors", "error_count", "status_diffs", "anomalies", "status_diff_count", "matched_count", "hits", "count", "sent"):
            val = probe_ev.get(key)
            if isinstance(val, int) and not isinstance(val, bool) and val > 0:
                probe_count = val
                break
        if probe_count == 0 and any(probe_ev.values()):
            probe_count = 1

    # WAF suspected indicator
    waf_ev = ev.get("waf")
    waf_count = 1 if isinstance(waf_ev, dict) and waf_ev.get("detected") else 0

    return {
        "error": error_count,
        "boolean": boolean_count,
        "union": union_count,
        "timing": timing_count,
        "probe": probe_count,
        "waf": waf_count,
    }


def _index_summaries(report_data: dict[str, Any]) -> tuple[list[str], dict[str, dict[str, Any]]]:
    order: list[str] = []
    mapping: dict[str, dict[str, Any]] = {}
    summaries = report_data.get("summaries")
    if not isinstance(summaries, list):
        return order, mapping
    for item in summaries:
        if not isinstance(item, dict):
            continue
        param = item.get("parameter")
        if not isinstance(param, str) or not param:
            continue
        if param not in mapping:
            order.append(param)
        mapping[param] = item
    return order, mapping


def compare_reports(base_report: dict[str, Any], target_report: dict[str, Any]) -> dict[str, Any]:
    """Compare two scan report dicts offline without modifying either input.

    Works cleanly with both legacy reports (without `meta`) and v3 reports.
    """
    if not isinstance(base_report, dict) or not isinstance(target_report, dict):
        raise ValueError("base_report and target_report must be JSON objects")

    base_bl = base_report.get("baseline") if isinstance(base_report.get("baseline"), dict) else {}
    target_bl = target_report.get("baseline") if isinstance(target_report.get("baseline"), dict) else {}

    base_median = _safe_float(base_bl.get("median_time"))
    target_median = _safe_float(target_bl.get("median_time"))
    if base_median is not None and target_median is not None:
        median_delta: float | None = round(target_median - base_median, 6)
    else:
        median_delta = None

    base_order, base_map = _index_summaries(base_report)
    target_order, target_map = _index_summaries(target_report)

    all_params: list[str] = list(base_order)
    for param in target_order:
        if param not in base_map:
            all_params.append(param)

    counts = {
        "regressed": 0,
        "resolved": 0,
        "unchanged": 0,
        "added": 0,
        "removed": 0,
    }
    parameters: list[dict[str, Any]] = []

    for param in all_params:
        in_base = param in base_map
        in_target = param in target_map

        if in_base and not in_target:
            base_item = base_map[param]
            base_status = str(base_item.get("status") or "not_tested")
            change = "removed"
            counts[change] += 1
            parameters.append(
                {
                    "parameter": param,
                    "change": change,
                    "base_status": base_status,
                    "target_status": None,
                    "base_signals": _extract_signals(base_item),
                    "target_signals": {},
                }
            )
            continue

        if in_target and not in_base:
            target_item = target_map[param]
            target_status = str(target_item.get("status") or "not_tested")
            change = "added"
            counts[change] += 1
            parameters.append(
                {
                    "parameter": param,
                    "change": change,
                    "base_status": None,
                    "target_status": target_status,
                    "base_signals": {},
                    "target_signals": _extract_signals(target_item),
                }
            )
            continue

        base_item = base_map[param]
        target_item = target_map[param]
        base_status = str(base_item.get("status") or "not_tested")
        target_status = str(target_item.get("status") or "not_tested")
        base_rank = _STATUS_RANK.get(base_status, 0)
        target_rank = _STATUS_RANK.get(target_status, 0)

        if target_rank > base_rank:
            change = "regressed"
        elif target_rank < base_rank:
            change = "resolved"
        else:
            change = "unchanged"

        counts[change] += 1
        parameters.append(
            {
                "parameter": param,
                "change": change,
                "base_status": base_status,
                "target_status": target_status,
                "base_signals": _extract_signals(base_item),
                "target_signals": _extract_signals(target_item),
            }
        )

    return {
        "base_generated_at": base_report.get("generated_at"),
        "target_generated_at": target_report.get("generated_at"),
        "baseline_delta": {
            "median_time_delta": median_delta,
            "base_stable": bool(base_bl.get("is_stable", False)),
            "target_stable": bool(target_bl.get("is_stable", False)),
        },
        "summary_counts": counts,
        "parameters": parameters,
    }


def format_diff_table(diff: dict[str, Any]) -> str:
    """Render a concise human-readable CLI summary of a report diff."""
    lines: list[str] = []
    lines.append(
        f"Diff: base={diff.get('base_generated_at') or '-'} -> "
        f"target={diff.get('target_generated_at') or '-'}"
    )
    bl = diff.get("baseline_delta") or {}
    delta = bl.get("median_time_delta")
    delta_str = f"{delta:+.4f}s" if isinstance(delta, (int, float)) else "n/a"
    lines.append(
        f"Baseline: median_time_delta={delta_str} "
        f"stable={bl.get('base_stable')}->{bl.get('target_stable')}"
    )
    counts = diff.get("summary_counts") or {}
    lines.append(
        "Summary: "
        + ", ".join(
            f"{k}={counts.get(k, 0)}"
            for k in ("regressed", "resolved", "unchanged", "added", "removed")
        )
    )
    params = diff.get("parameters") or []
    if not params:
        lines.append("(no parameters)")
        return "\n".join(lines)
    lines.append("")
    lines.append(f"{'PARAMETER':<24} {'CHANGE':<12} {'BASE':<14} {'TARGET':<14}")
    lines.append("-" * 68)
    for row in params:
        lines.append(
            f"{str(row.get('parameter', '')):<24} "
            f"{str(row.get('change', '')):<12} "
            f"{str(row.get('base_status') or '-'):<14} "
            f"{str(row.get('target_status') or '-'):<14}"
        )
    return "\n".join(lines)
