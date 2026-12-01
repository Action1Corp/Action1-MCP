"""Request-local throttle evidence across authentication, streaming and retries."""

from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass

import anyio
import httpx2

from action1_mcp.action1_api.rate_limit import RequestGate
from action1_mcp.action1_api.response_errors import (
    parse_retry_after_seconds,
    response_retry_after_seconds,
)
from action1_mcp.exceptions import RateLimited


@dataclass
class ThrottleEvidence:
    gate: RequestGate
    observed: bool = False
    retry_at: float | None = None

    def failure(self) -> RateLimited | None:
        if not self.observed:
            return None
        delay = (
            max(0.0, self.retry_at - anyio.current_time()) if self.retry_at is not None else None
        )
        return RateLimited(delay, upstream=True)


_current: ContextVar[ThrottleEvidence | None] = ContextVar("action1_throttle", default=None)


@contextmanager
def capture_throttling(gate: RequestGate) -> Generator[ThrottleEvidence]:
    evidence = ThrottleEvidence(gate)
    token = _current.set(evidence)
    try:
        yield evidence
    finally:
        _current.reset(token)


def observe_response(response: httpx2.Response, *, complete: bool = False) -> None:
    evidence = _current.get()
    if evidence is None:
        return
    if response.status_code == 429:
        delay = (
            response_retry_after_seconds(response)
            if complete
            else parse_retry_after_seconds(response.headers.get("Retry-After"))
        )
        evidence.observed = True
        if not complete:
            evidence.retry_at = anyio.current_time() + delay if delay is not None else None
        elif delay is not None and evidence.retry_at is None:
            evidence.retry_at = anyio.current_time() + delay
        if evidence.retry_at is not None:
            evidence.gate.defer(max(0.0, evidence.retry_at - anyio.current_time()))
    elif complete:
        evidence.observed = False
        evidence.retry_at = None
