from __future__ import annotations

import logging
import os
import sys
import time
from dataclasses import dataclass
from urllib.parse import urljoin

import requests

import config
from core import scope
from core.models import HttpResponse
from core.redaction import scrub

log = logging.getLogger(__name__)


class BudgetExhausted(RuntimeError):
    """Đã chạm trần MAX_REQUESTS_PER_SCAN."""

    def __init__(self, message: str = "", *, partial: list | None = None) -> None:
        super().__init__(message)
        self.partial: list = list(partial) if partial else []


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
        self.sensitive_values: tuple[str, ...] = ()

        self.session = requests.Session()
        self.session.trust_env = False  # không dùng proxy môi trường
        self.session.headers.update(
            {
                "User-Agent": config.USER_AGENT,
                "Accept": "*/*",
            }
        )
        if headers:
            self.session.headers.update(headers)
        if cookie_file:
            try:
                self._load_cookies(cookie_file)
            except Exception:
                self.session.close()
                raise

    def _load_cookies(self, cookie_file: str) -> None:
        try:
            if cookie_file == "-":
                raw = sys.stdin.read(config.MAX_COOKIE_FILE_BYTES + 1)
                if len(raw.encode("utf-8", "replace")) > config.MAX_COOKIE_FILE_BYTES:
                    raise RuntimeError(
                        f"cookie stdin exceeds {config.MAX_COOKIE_FILE_BYTES} bytes"
                    )
            else:
                st = os.stat(cookie_file)
                if st.st_size > config.MAX_COOKIE_FILE_BYTES:
                    raise RuntimeError(
                        f"cookie file exceeds {config.MAX_COOKIE_FILE_BYTES} bytes"
                    )
                if hasattr(os, "geteuid") and os.geteuid() == st.st_uid and st.st_mode & 0o077:
                    log.warning(
                        "cookie file %s is group/world accessible; chmod 600 recommended",
                        cookie_file,
                    )
                with open(cookie_file, "r", encoding="utf-8") as fh:
                    raw = fh.read()
        except OSError as exc:
            raise RuntimeError(f"cannot read cookie file: {exc}") from exc
        raw = raw.strip()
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

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict | list | None = None,
        files: list | None = None,
        allow_redirects: bool = False,
        retry: bool = True,
        delay: float | None = None,
    ) -> HttpResponse:
        method = method.upper()
        if allow_redirects:
            raise ValueError("automatic redirects are not supported")
        if method not in config.ALLOWED_METHODS:
            raise ValueError(f"method {method!r} not allowed")
        scope.validate_url(url)
        effective_delay = delay if delay is not None else self.delay
        if effective_delay and effective_delay > 0:
            time.sleep(effective_delay)

        # POST có thể gây hiệu ứng phụ nên không tự retry.
        can_retry = retry and method == "GET"
        max_attempts = 1 + (config.MAX_RETRIES if can_retry else 0)
        attempt = 0
        last: HttpResponse | None = None

        while attempt < max_attempts:
            self._check_budget()
            attempt += 1
            self.stats.sent += 1
            started = time.perf_counter()
            try:
                if method == "GET":
                    resp = self.session.get(
                        url,
                        timeout=self.timeout,
                        allow_redirects=allow_redirects,
                        headers=headers,
                    )
                else:
                    extra = {"files": files} if files is not None else {}
                    resp = self.session.request(
                        method,
                        url,
                        timeout=self.timeout,
                        allow_redirects=allow_redirects,
                        headers=headers,
                        data=data,
                        json=json_body,
                        **extra,
                    )
                elapsed = time.perf_counter() - started
                body = resp.text
                raw_redirect = resp.headers.get("Location") or resp.headers.get(
                    "location"
                )
                redirect = urljoin(url, raw_redirect) if raw_redirect else None
                last = HttpResponse(
                    url=url,
                    status_code=resp.status_code,
                    headers=dict(resp.headers),
                    body=body,
                    response_length=len(body),
                    response_time=elapsed,
                    redirect_location=redirect,
                    attempt=attempt,
                    method=method,
                )
                if redirect:
                    try:
                        scope.validate_redirect(redirect)
                    except scope.ScopeError:
                        log.warning(
                            "out-of-scope redirect from %s -> %s",
                            scrub(url, self.sensitive_values),
                            scrub(redirect, self.sensitive_values)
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
                    error=scrub(str(exc), self.sensitive_values),
                    method=method,
                )
                if attempt >= max_attempts:
                    break
                time.sleep(0.2)
            except requests.RequestException as exc:
                elapsed = time.perf_counter() - started
                last = HttpResponse(
                    url=url,
                    status_code=None,
                    headers={},
                    body="",
                    response_length=0,
                    response_time=elapsed,
                    attempt=attempt,
                    error=scrub(str(exc), self.sensitive_values),
                    method=method,
                )
                break

        if last is None:
            raise RuntimeError("request loop produced no result")
        return last

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        allow_redirects: bool = False,
        retry: bool = True,
        delay: float | None = None,
    ) -> HttpResponse:
        return self.request(
            "GET",
            url,
            headers=headers,
            allow_redirects=allow_redirects,
            retry=retry,
            delay=delay,
        )

    @staticmethod
    def detect_login_redirect(response: HttpResponse) -> bool:
        if not response.redirect_location:
            return False
        loc = response.redirect_location.lower()
        return any(
            token in loc
            for token in ("login", "signin", "sign-in", "auth", "session")
        )
