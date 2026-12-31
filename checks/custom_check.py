"""Gửi payload tùy chỉnh của người dùng; chỉ quan sát phản hồi, không khai thác."""

from __future__ import annotations

from datetime import datetime, timezone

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
    payloads: list[str] | None = None,
) -> list[CheckObservation]:
    if not payloads:
        return []
    tpl = template or RequestTemplate(url=url, method="GET")
    point = parse_point(parameter)
    out: list[CheckObservation] = []
    ref = (
        f"status={sorted(baseline.status_codes)} "
        f"len_med={baseline.median_response_length:.0f} "
        f"stable={baseline.is_stable}"
    )
    for index, payload in enumerate(payloads, start=1):
        try:
            built = tpl.build(point, payload)
        except (parser.ParserError, TargetError):
            continue
        try:
            resp = send_built(requester, built)
        except BudgetExhausted as exc:
            exc.partial = out
            raise
        out.append(
            CheckObservation(
                test_id=f"custom_{index:02d}",
                parameter=point.label,
                technique="custom",
                timestamp=datetime.now(timezone.utc).isoformat(),
                response=resp,
                baseline_reference=ref,
                iteration=1,
                evidence={
                    "payload": payload,
                    "name": "custom payload",
                    "kind": "custom",
                    "context": "custom",
                    "injection_point": point.label,
                    "location": point.location,
                    "method": tpl.method,
                },
            )
        )
    return out
