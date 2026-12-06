"""Dò ranh giới số cột + canary tĩnh; không đọc metadata / dữ liệu."""

from __future__ import annotations

from datetime import datetime, timezone

import config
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
    if not baseline.is_stable:
        return []
    out: list[CheckObservation] = []
    ref = f"median_len={baseline.median_response_length:.0f} max_cols={config.MAX_UNION_COLUMNS}"
    for case in cases.union_cases(config.MAX_UNION_COLUMNS):
        try:
            new_url = parser.set_param(url, parameter, case.payload_template, allowlist)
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
                evidence={
                    "payload": case.payload_template,
                    "canary": case.canary,
                    "columns": int(case.test_id.split("_")[-1]),
                },
            )
        )
    return out