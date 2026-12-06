"""Cặp Boolean đối lập, nhiều vòng, chỉ chạy khi baseline ổn định."""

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
    ref = f"median_len={baseline.median_response_length:.0f} stable=True"
    for case in cases.boolean_cases():
        for rnd in range(config.BOOLEAN_ROUNDS):
            for branch, value in (("true", case.true_value), ("false", case.false_value)):
                try:
                    new_url = parser.set_param(url, parameter, value, allowlist)
                except parser.ParserError:
                    continue
                resp = requester.get(new_url)
                out.append(
                    CheckObservation(
                        test_id=f"{case.test_id}_{branch}",
                        parameter=parameter,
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
                        },
                    )
                )
    return out