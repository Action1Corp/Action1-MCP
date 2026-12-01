import anyio
import pytest

from action1_mcp.action1_api.rate_limit import Action1RateLimiter
from action1_mcp.exceptions import RateLimited


@pytest.mark.anyio
async def test_rate_limiter_waits_after_rolling_window_is_full() -> None:
    now = 0.0
    sleeps: list[float] = []

    def clock() -> float:
        return now

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay

    limiter = Action1RateLimiter(limit=25, period_seconds=60, clock=clock, sleep=sleep)
    for _request in range(25):
        await limiter.acquire()

    await limiter.acquire()

    assert sleeps == [60.0]


@pytest.mark.anyio
async def test_cooldown_extends_without_shortening_and_counts_admissions() -> None:
    now = 0.0
    sleeps: list[float] = []

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay

    gate = Action1RateLimiter(limit=1, clock=lambda: now, sleep=sleep)
    await gate.acquire()
    gate.defer(10)
    gate.defer(5)
    error = gate.cooldown_error()
    assert error is not None and error.retry_after_seconds == 10
    await gate.acquire()
    assert sleeps == [60]
    assert gate.cooldown_error() is None


@pytest.mark.anyio
async def test_waiter_rechecks_extended_cooldown_and_eventually_admits() -> None:
    now = 0.0
    sleeps: list[float] = []
    waiting = anyio.Event()

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        if len(sleeps) == 1:
            waiting.set()
            await anyio.sleep_forever()
        now += delay

    gate = Action1RateLimiter(clock=lambda: now, sleep=sleep)
    gate.defer(0.01)
    with anyio.fail_after(1):
        async with anyio.create_task_group() as group:
            group.start_soon(gate.acquire)
            await waiting.wait()
            gate.defer(0.02)
    assert sleeps == [0.01, 0.02]
    assert now == 0.02
    assert gate.cooldown_error() is None


@pytest.mark.anyio
async def test_cancelled_waiter_leaves_no_reserved_admission() -> None:
    now = 0.0
    waiting = anyio.Event()
    sleep_cancelled = anyio.Event()

    async def sleep(_delay: float) -> None:
        waiting.set()
        try:
            await anyio.sleep_forever()
        finally:
            sleep_cancelled.set()

    gate = Action1RateLimiter(limit=1, clock=lambda: now, sleep=sleep)
    await gate.acquire()
    async with anyio.create_task_group() as group:
        group.start_soon(gate.acquire)
        await waiting.wait()
        group.cancel_scope.cancel()
    assert sleep_cancelled.is_set()
    now = 60
    with anyio.fail_after(1):
        await gate.acquire()


@pytest.mark.anyio
async def test_quota_delay_does_not_replace_the_advertised_cooldown() -> None:
    gate = Action1RateLimiter(limit=1, period_seconds=60, clock=lambda: 0)
    await gate.acquire()
    gate.defer(10)
    with anyio.fail_after(30), pytest.raises(RateLimited) as caught:
        await gate.acquire()
    assert caught.value.retry_after_seconds == 10
