"""Nhóm kiểm tra phản ứng cú pháp — chỉ gửi và đóng gói observation."""

from __future__ import annotations

from datetime import datetime, timezone

from checks import cases
from core import parser
from core.models import BaselineResult, CheckObservation
from core.requester import Requester


def run(
    url: str,
    parameter: str,
    allowlist: list[str],
    baseline: BaselineResult,
    requester: Requester,
) -> list[CheckObservation]:
    out: list[CheckObservation] = []
    ref = (
        f"status={sorted(baseline.status_codes)} "
        f"len_med={baseline.median_response_length:.0f} "
        f"stable={baseline.is_stable}"
    )
    for case in cases.error_cases():
        try:
            new_url = parser.set_param(url, parameter, case.input_value, allowlist)
        except parser.ParserError:
            continue
        resp = requester.get(new_url)
        out.append(
            CheckObservation(
                test_id=case.test_id,
                parameter=parameter,
                technique=case.technique,
                timestamp=datetime.now(timezone.utc).isoformat(),
                response=resp,
                baseline_reference=ref,
                iteration=1,
                evidence={"payload": case.input_value, "name": case.name},
            )
        )
    return out