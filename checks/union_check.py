"""Dò ranh giới số cột + canary tĩnh; không đọc metadata / dữ liệu."""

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
    ref = f"median_len={baseline.median_response_length:.0f} max_cols={config.MAX_UNION_COLUMNS}"
    for case in cases.union_cases(config.MAX_UNION_COLUMNS, profile, context):
        try:
            built = tpl.build(point, case.payload_template)
        except (parser.ParserError, TargetError):
            continue
        try:
            resp = send_built(requester, built)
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
                iteration=1,
                evidence={
                    "payload": case.payload_template,
                    "canary": case.canary,
                    "columns": int(case.test_id.split("_")[-1]),
                    "context": case.context,
                    "injection_point": point.label,
                    "location": point.location,
                    "method": tpl.method,
                },
            )
        )
    return out
