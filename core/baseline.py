"""Baseline đa mẫu: median thời gian, MAD, độ tương đồng, is_stable."""

from __future__ import annotations

import statistics
from difflib import SequenceMatcher

import config
from analyzer import normalizer
from core.models import BaselineResult, HttpResponse
from core.requester import Requester
from core.target import RequestTemplate, send_built


def _median(values: list[float]) -> float:
    return statistics.median(values) if values else 0.0


def _mad(values: list[float], center: float) -> float:
    if not values:
        return 0.0
    return statistics.median(abs(v - center) for v in values)


def _sim(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def collect(
    url: str,
    requester: Requester,
    *,
    reflect_values: list[str] | None = None,
    samples: int | None = None,
    template: RequestTemplate | None = None,
) -> BaselineResult:
    n = samples if samples is not None else config.BASELINE_SAMPLES
    responses: list[HttpResponse] = []
    normalized: list[str] = []

    for _ in range(n):
        if template is not None:
            resp = send_built(requester, template.build())
        else:
            resp = requester.get(url)
        if requester.detect_login_redirect(resp):
            raise RuntimeError("session appears lost (login redirect on baseline)")
        if resp.error:
            raise RuntimeError(f"baseline request failed: {resp.error}")
        responses.append(resp)
        normalized.append(normalizer.normalize(resp.body, reflect_values))

    times = [r.response_time for r in responses if r.ok]
    lengths = [float(len(b)) for b in normalized]
    statuses = {r.status_code for r in responses if r.status_code is not None}

    center_t = _median(times)
    mad_t = _mad(times, center_t)
    max_t = max(times) if times else 0.0
    center_len = _median(lengths)

    sims: list[float] = []
    for i in range(len(normalized) - 1):
        sims.append(_sim(normalized[i], normalized[i + 1]))
    mean_sim = statistics.fmean(sims) if sims else 1.0

    is_dynamic = mean_sim < config.SIMILARITY_HIGH_THRESHOLD
    is_stable = (
        len(responses) >= max(2, n)
        and len(statuses) == 1
        and mean_sim >= config.SIMILARITY_HIGH_THRESHOLD
    )

    return BaselineResult(
        samples=responses,
        median_time=center_t,
        mad_time=mad_t,
        max_time=max_t,
        median_response_length=center_len,
        status_codes=statuses,
        similarity_scores=sims,
        is_dynamic=is_dynamic,
        is_stable=is_stable,
        normalized_bodies=normalized,
    )