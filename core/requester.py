"""Cổng HTTP duy nhất — scope-checked, budgeted, đo thời gian từng lần thử."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

import requests

import config
from core import scope
from core.models import HttpResponse

log = logging.getLogger(__name__)


class BudgetExhausted(RuntimeError):
    """Đã chạm trần MAX_REQUESTS_PER_SCAN."""


@dataclass
class RequesterStats:
    sent: int = 0
    budget: int = 0


class Requester:
    def __init__(
        self,
        cookie_file: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
        delay: float | None = None,
        budget: int | None = None,
    ) -> None:
        self.timeout = timeout if timeout is not None else config.TIMEOUT
        self.delay = delay if delay is not None else config.REQUEST_DELAY
        self.budget = budget if budget is not None else config.MAX_REQUESTS_PER_SCAN
        self.stats = RequesterStats(budget=self.budget)

        self.session = requests.Session()
        self.session.trust_env = False  # không dùng proxy môi trường
        self.session.headers.update(
            {"User-Agent": config.USER_AGENT, "Accept": "*/*"}
        )
        if headers:
            self.session.headers.update(headers)
        if cookie_file:
            self._load_cookies(cookie_file)

    def _load_cookies(self, cookie_file: str) -> None:
        try:
            with open(cookie_file, "r", encoding="utf-8") as fh:
                raw = fh.read().strip()
        except OSError as exc:
            raise RuntimeError(f"cannot read cookie file: {exc}") from exc
        if not raw:
            return
        for chunk in raw.split(";"):
            chunk = chunk.strip()
            if not chunk or "=" not in chunk:
                continue
            k, v = chunk.split("=", 1)
            self.session.cookies.set(k.strip(), v.strip())

    def _check_budget(self) -> None:
        if self.stats.sent >= self.budget:
            raise BudgetExhausted(f"request budget {self.budget} exhausted")

    def get(
        self,
        url: str,
        *,
        allow_redirects: bool = False,
        retry: bool = True,
        delay: float | None = None,
    ) -> HttpResponse:
        scope.validate_url(url)
        effective_delay = delay if delay is not None else self.delay
        if effective_delay and effective_delay > 0:
            time.sleep(effective_delay)

        max_attempts = 1 + (config.MAX_RETRIES if retry else 0)
        attempt = 0
        last: HttpResponse | None = None

        while attempt < max_attempts:
            self._check_budget()
            attempt += 1
            self.stats.sent += 1
            started = time.perf_counter()
            try:
                resp = self.session.get(
                    url, timeout=self.timeout, allow_redirects=allow_redirects
                )
                elapsed = time.perf_counter() - started
                body = resp.text
                redirect = resp.headers.get("Location")
                last = HttpResponse(
                    url=url,
                    status_code=resp.status_code,
                    headers=dict(resp.headers),
                    body=body,
                    response_length=len(body),
                    response_time=elapsed,
                    redirect_location=redirect,
                    attempt=attempt,
                )
                if redirect:
                    try:
                        scope.validate_redirect(redirect)
                    except scope.ScopeError:
                        log.warning(
                            "out-of-scope redirect from %s -> %s", url, redirect
                        )
                        raise
                break
            except (requests.ConnectionError, requests.Timeout) as exc:
                elapsed = time.perf_counter() - started
                last = HttpResponse(
                    url=url,
                    status_code=None,
                    headers={},
                    body="",
                    response_length=0,
                    response_time=elapsed,
                    attempt=attempt,
                    error=str(exc),
                )
                if attempt >= max_attempts:
                    break
                time.sleep(0.2)

        if last is None:
            raise RuntimeError("request loop produced no result")
        return last

    @staticmethod
    def detect_login_redirect(response: HttpResponse) -> bool:
        if response.redirect_location:
            loc = response.redirect_location.lower()
            if "login" in loc or "signin" in loc:
                return True
        if response.status_code in (301, 302, 303, 307, 308):
            return True
        return False