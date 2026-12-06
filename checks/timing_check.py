"""Latency Monitoring: đo nhiều mẫu, tắt retry, không delay giữa request."""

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
    ref = f"median={baseline.median_time:.3f}s mad={baseline.mad_time:.3f}s"
    for case in cases.timing_cases():
        try:
            new_url = parser.set_param(url, parameter, case.input_value, allowlist)
        except parser.ParserError:
            continue
        for i in range(config.TIMING_SAMPLES):
            resp = requester.get(new_url, retry=False, delay=0.0)
            out.append(
                CheckObservation(
                    test_id=case.test_id,
                    parameter=parameter,
                    technique=case.technique,
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    response=resp,
                    baseline_reference=ref,
                    iteration=i + 1,
                    evidence={
                        "payload": case.input_value,
                        "name": case.name,
                        "kind": "latency_monitoring",
                    },
                )
            )
    return out