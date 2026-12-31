"""Probe vượt xác thực và nhiều câu lệnh; chỉ gửi và đóng gói observation."""

from __future__ import annotations

from datetime import datetime, timezone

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
    tpl = template or RequestTemplate(url=url, method="GET")
    point = parse_point(parameter)
    out: list[CheckObservation] = []
    ref = (
        f"status={sorted(baseline.status_codes)} "
        f"len_med={baseline.median_response_length:.0f} "
        f"stable={baseline.is_stable}"
    )
    for case in cases.probe_cases(profile, context):
        try:
            built = tpl.build(point, case.input_value)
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
                technique="probe",
                timestamp=datetime.now(timezone.utc).isoformat(),
                response=resp,
                baseline_reference=ref,
                iteration=1,
                evidence={
                    "payload": case.input_value,
                    "name": case.name,
                    "kind": "probe",
                    "probe": case.probe,
                    "context": case.context,
                    "injection_point": point.label,
                    "location": point.location,
                    "method": tpl.method,
                },
            )
        )
    return out
