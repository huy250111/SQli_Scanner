"""Cặp Boolean đối lập, nhiều vòng, chỉ chạy khi baseline ổn định."""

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
    ref = f"median_len={baseline.median_response_length:.0f} stable=True"
    for case in cases.boolean_cases(profile, context):
        for rnd in range(config.BOOLEAN_ROUNDS):
            for branch, value in (("true", case.true_value), ("false", case.false_value)):
                try:
                    built = tpl.build(point, value)
                except (parser.ParserError, TargetError):
                    continue
                try:
                    resp = send_built(requester, built)
                except BudgetExhausted as exc:
                    exc.partial = out
                    raise
                out.append(
                    CheckObservation(
                        test_id=f"{case.test_id}_{branch}",
                        parameter=point.label,
                        technique=case.technique,
                        timestamp=datetime.now(timezone.utc).isoformat(),
                        response=resp,
                        baseline_reference=ref,
                        iteration=rnd + 1,
                        evidence={
                            "payload": value,
                            "branch": branch,
                            "round": rnd + 1,
                            "case": case.test_id,
                            "name": case.name,
                            "context": case.context,
                            "injection_point": point.label,
                            "location": point.location,
                            "method": tpl.method,
                        },
                    )
                )
    return out
