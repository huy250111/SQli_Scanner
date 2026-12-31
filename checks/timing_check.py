"""Latency Monitoring: đo nhiều mẫu, tắt retry, không delay giữa request."""

from __future__ import annotations

from datetime import datetime, timezone

import config
from checks import cases
from core import parser
from core.models import BaselineResult, CheckObservation
from core.requester import BudgetExhausted, Requester
from core.target import RequestTemplate, TargetError, parse_point, send_built


def run(
    url: str,
    parameter: str,
    allowlist: list[str],
    baseline: BaselineResult,
    requester: Requester,
    *,
    template: RequestTemplate | None = None,
    profile: str = "auto",
    context: str = "auto",
) -> list[CheckObservation]:
    if not baseline.is_stable:
        return []
    tpl = template or RequestTemplate(url=url, method="GET")
    point = parse_point(parameter)
    out: list[CheckObservation] = []
    ref = f"median={baseline.median_time:.3f}s mad={baseline.mad_time:.3f}s"
    for case in cases.timing_cases(profile, context):
        try:
            built = tpl.build(point, case.input_value)
        except (parser.ParserError, TargetError):
            continue
        for i in range(config.TIMING_SAMPLES):
            try:
                resp = send_built(requester, built, retry=False, delay=0.0)
            except BudgetExhausted as exc:
                exc.partial = out
                raise
            out.append(
                CheckObservation(
                    test_id=case.test_id,
                    parameter=point.label,
                    technique=case.technique,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    response=resp,
                    baseline_reference=ref,
                    iteration=i + 1,
                    evidence={
                        "payload": case.input_value,
                        "name": case.name,
                        "kind": "latency_monitoring",
                        "sleep_seconds": case.sleep_seconds,
                        "engine": case.engine,
                        "context": context,
                        "injection_point": point.label,
                        "location": point.location,
                        "method": tpl.method,
                    },
                )
            )
    return out
