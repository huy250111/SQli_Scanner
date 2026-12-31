"""Hợp đồng dữ liệu: HttpResponse, BaselineResult, CheckObservation, DetectionSummary."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class HttpResponse:
    url: str
    status_code: int | None
    headers: dict[str, str]
    body: str
    response_length: int
    response_time: float
    redirect_location: str | None = None
    attempt: int = 1
    error: str | None = None
    method: str = "GET"

    @property
    def ok(self) -> bool:
        return self.error is None and self.status_code is not None


@dataclass
class BaselineResult:
    samples: list[HttpResponse]
    median_time: float
    mad_time: float
    max_time: float
    median_response_length: float
    status_codes: set[int]
    similarity_scores: list[float]
    is_dynamic: bool
    is_stable: bool
    normalized_bodies: list[str] = field(default_factory=list)


@dataclass
class CheckObservation:
    test_id: str
    parameter: str
    technique: str
    timestamp: str
    response: HttpResponse
    baseline_reference: str
    iteration: int = 1
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectionSummary:
    parameter: str
    status: str
    confidence_notes: list[str] = field(default_factory=list)
    observations: list[CheckObservation] = field(default_factory=list)
    evidence_summary: dict[str, Any] = field(default_factory=dict)