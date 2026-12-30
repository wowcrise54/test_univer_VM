from __future__ import annotations

import logging
import threading
import time
import warnings
from array import array
from contextlib import ExitStack
from typing import Any

from requests import RequestException, Response, Timeout
from requests.adapters import HTTPAdapter
from urllib3.exceptions import InsecureRequestWarning
from urllib3.exceptions import TimeoutError as UrllibTimeout
from urllib3.util import Retry

from ..diagnostics import DiagnosticSession, log_event

_TLS_WARNING_LOCK = threading.Lock()
_TLS_WARNING_LOGGED = False


def _note_tls_verification_disabled() -> None:
    """Replace urllib3's per-request warning with one structured log record.

    Disabled verification is a deliberate setting (MPVM_VERIFY_TLS=false), so a
    warning on every request only buries real problems in the console.
    """
    global _TLS_WARNING_LOGGED
    warnings.filterwarnings("ignore", category=InsecureRequestWarning)
    with _TLS_WARNING_LOCK:
        if _TLS_WARNING_LOGGED:
            return
        _TLS_WARNING_LOGGED = True
    log_event(
        "mpvm-http",
        "tls.verification.disabled",
        level=logging.WARNING,
        hint="Set MPVM_VERIFY_TLS=true and trust the MP VM CA to enable verification",
    )


def build_retry_adapter() -> HTTPAdapter:
    retry = Retry(
        total=3,
        connect=3,
        read=3,
        status=3,
        backoff_factor=0.8,
        status_forcelist=(429, 500, 502, 503, 504),
        # A status/read retry may replay a request after MP VM has already
        # applied it. Mutations are retried only by the workflow layer, where
        # an idempotency key and persisted progress are available.
        allowed_methods=("GET", "HEAD", "OPTIONS"),
        raise_on_status=False,
        respect_retry_after_header=True,
    )
    return HTTPAdapter(max_retries=retry)


def _is_timeout(error: BaseException) -> bool:
    # requests can wrap an exhausted read timeout in ConnectionError(MaxRetryError).
    cause = error.args[0] if error.args else None
    return isinstance(error, Timeout | UrllibTimeout | TimeoutError) or isinstance(
        getattr(cause, "reason", cause), UrllibTimeout | TimeoutError,
    )


class LimitedSession(DiagnosticSession):
    def __init__(self) -> None:
        super().__init__()
        self._permit_wait_us = 0
        self._http_us = 0
        self._timeouts = 0
        self._permit_timeouts = 0
        self._responses_429 = 0
        # Only short-lived, per-card worker sessions collect individual timings.
        self.http_samples_us: array[int] | None = None

    def telemetry(self) -> dict[str, int]:
        return {
            **super().telemetry(), "permit_wait_us": self._permit_wait_us, "http_us": self._http_us,
            "timeouts": self._timeouts, "permit_timeouts": self._permit_timeouts, "responses_429": self._responses_429,
        }

    def _send_request(self, method: str, url: str, **kwargs: Any) -> Response:
        from ..services.personal_sessions import ReconnectRequired, invalidate, refresh

        if kwargs.get("headers"):
            kwargs["headers"] = dict(kwargs["headers"])
        response, token = self._attempt(method, url, **kwargs)
        if response.status_code == 401 and token:
            response.close()
            refreshed = refresh(token)
            if method.upper() not in ("GET", "HEAD", "OPTIONS"):
                raise ReconnectRequired()
            kwargs["headers"]["Authorization"] = f"Bearer {refreshed}"
            response, _ = self._attempt(method, url, **kwargs)
            if response.status_code == 401:
                response.close()
                invalidate(refreshed)
                raise ReconnectRequired()
        return response

    def _attempt(self, method: str, url: str, **kwargs: Any) -> tuple[Response, str | None]:
        from ..execution_fence import before_mutation
        from ..services.mpvm_capacity import permit
        from ..services.personal_sessions import check_request

        with ExitStack() as stack:
            waiting = time.perf_counter_ns()
            try:
                results = stack.enter_context(permit(url))
            except Timeout:
                self._permit_timeouts += 1
                raise
            finally:
                self._permit_wait_us += (time.perf_counter_ns() - waiting) // 1000
            token = check_request(url, kwargs.get("headers"))
            before_mutation(method)
            started = time.perf_counter_ns()
            try:
                response = super()._send_request(method, url, **kwargs)
            except RequestException as exc:
                self._timeouts += int(_is_timeout(exc))
                raise
            finally:
                elapsed = (time.perf_counter_ns() - started) // 1000
                self._http_us += elapsed
                if self.http_samples_us is not None:
                    self.http_samples_us.append(elapsed)
            self._responses_429 += int(response.status_code == 429)
            for retry in getattr(getattr(response.raw, "retries", None), "history", ()) or ():
                self._responses_429 += int(getattr(retry, "status", None) == 429)
                if isinstance(error := getattr(retry, "error", None), BaseException):
                    self._timeouts += int(_is_timeout(error))
            results.append(response)
            if kwargs.get("stream"):
                held = stack.pop_all()
                close = response.close

                def release_stream() -> None:
                    try:
                        close()
                    finally:
                        held.close()

                response.close = release_stream  # type: ignore[method-assign]
            return response, token


def build_session(*, verify_tls: bool) -> DiagnosticSession:
    session = LimitedSession()
    session.verify = verify_tls
    if not verify_tls:
        _note_tls_verification_disabled()
    session.headers.update({"User-Agent": "mp-vm-rest-client/1.0"})
    session.mount("https://", build_retry_adapter())
    session.mount("http://", build_retry_adapter())
    return session
