"""One loader-owned snapshot with monotonic expiry and shared successful loads."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import anyio


@dataclass(frozen=True)
class _CacheEntry[T]:
    value: T
    expires_at: float


class SnapshotCache[T]:
    """Cache one fixed loader's successful result for its owning adapter."""

    def __init__(
        self,
        loader: Callable[[], Awaitable[T]],
        ttl_seconds: float,
        *,
        clock: Callable[[], float] = anyio.current_time,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("cache TTL must be positive")
        self._ttl_seconds = ttl_seconds
        self._loader = loader
        self._clock = clock
        self._entry: _CacheEntry[T] | None = None
        self._lock = anyio.Lock()

    async def get(self) -> T:
        """Return a fresh value, caching only a successful loader result."""
        now = self._clock()
        entry = self._entry
        if entry is not None and entry.expires_at > now:
            return entry.value
        async with self._lock:
            now = self._clock()
            entry = self._entry
            if entry is not None and entry.expires_at > now:
                return entry.value
            value = await self._loader()
            self._entry = _CacheEntry(value, self._clock() + self._ttl_seconds)
            return value
