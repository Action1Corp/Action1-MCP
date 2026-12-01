"""Process-local rolling-window admission for Action1 HTTP requests."""

from collections import deque
from collections.abc import Awaitable, Callable
from math import isfinite
from typing import Protocol

import anyio

from action1_mcp.exceptions import RateLimited


class RequestGate(Protocol):
    """Admission gate used before one upstream HTTP request."""

    async def acquire(self) -> None:
        """Wait until one request may be sent."""
        ...

    def defer(self, seconds: float, *, advertised: bool = True) -> None:
        """Postpone admission after an upstream rate limit."""
        ...


class Action1RateLimiter:
    """Admit no more than ``limit`` requests in one rolling period."""

    def __init__(
        self,
        *,
        limit: int = 25,
        period_seconds: float = 60.0,
        minimum_request_seconds: float = 0.0,
        clock: Callable[[], float] = anyio.current_time,
        sleep: Callable[[float], Awaitable[None]] = anyio.sleep,
    ) -> None:
        if limit < 1 or period_seconds <= 0 or minimum_request_seconds < 0:
            raise ValueError("rate-limit values must be positive")
        self._limit = limit
        self._period_seconds = period_seconds
        self._minimum_request_seconds = minimum_request_seconds
        self._clock = clock
        self._sleep = sleep
        self._admissions: deque[float] = deque()
        self._lock = anyio.Lock()
        self._cooldown_until = 0.0
        self._cooldown_advertised = False
        self._changed = anyio.Event()

    def defer(self, seconds: float, *, advertised: bool = True) -> None:
        """Extend the shared cooldown without shortening an existing restriction."""
        if not isfinite(seconds) or seconds < 0:
            raise ValueError("cooldown must be finite and non-negative")
        until = self._clock() + seconds
        if until >= self._cooldown_until:
            self._cooldown_until = until
            self._cooldown_advertised = advertised
            changed, self._changed = self._changed, anyio.Event()
            changed.set()

    def cooldown_error(self) -> RateLimited | None:
        remaining = self._cooldown_until - self._clock()
        if remaining <= 0:
            return None
        return RateLimited(remaining if self._cooldown_advertised else None)

    async def acquire(self) -> None:
        """Wait for capacity and record one admitted upstream request."""
        while True:
            async with self._lock:
                now = self._clock()
                cutoff = now - self._period_seconds
                while self._admissions and self._admissions[0] <= cutoff:
                    self._admissions.popleft()
                delay = max(0.0, self._cooldown_until - now)
                if len(self._admissions) >= self._limit:
                    delay = max(delay, self._admissions[0] + self._period_seconds - now)
                budget = anyio.current_effective_deadline() - anyio.current_time()
                if delay > 0 and delay + self._minimum_request_seconds >= budget:
                    raise self.cooldown_error() or RateLimited()
                if delay <= 0:
                    self._admissions.append(now)
                    return
                changed = self._changed
            # Wake on a new restriction as well as the original capacity timer.
            await self._wait_for_capacity_change(delay, changed)

    async def _wait_for_capacity_change(self, delay: float, changed: anyio.Event) -> None:
        async with anyio.create_task_group() as group:

            async def wake_on_change() -> None:
                await changed.wait()
                group.cancel_scope.cancel()

            group.start_soon(wake_on_change)
            await self._sleep(delay)
            group.cancel_scope.cancel()
