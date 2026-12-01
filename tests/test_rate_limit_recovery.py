"""Bounded recovery from Action1 throttling without losing cooldown evidence."""

import anyio
import httpx2
import pytest

from action1_mcp.action1_api.rate_limit import Action1RateLimiter
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.exceptions import RateLimited
from action1_mcp.failure_disposition import failure_disposition
from tests.support.action1_client import make_settings
from tests.support.api_version import versioned_api


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("headers", "body", "expected"),
    [
        ({"Retry-After": "4"}, {"details": {"retry_after": 12}}, 4),
        ({"Retry-After": "invalid"}, {"details": {"retry_after": 12}}, 12),
        ({}, {"details": {"retry_after": True}}, None),
    ],
)
async def test_exhausted_throttle_preserves_only_valid_delay(
    headers: dict[str, str], body: object, expected: float | None
) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        if isinstance(body, str):
            return httpx2.Response(429, headers=headers, text=body)
        return httpx2.Response(429, headers=headers, json=body)

    settings = make_settings().model_copy(update={"get_max_attempts": 1})
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        with pytest.raises(RateLimited) as caught:
            await Action1Transport(settings, http).get_json_object("/mock")
    assert caught.value.retry_after_seconds == expected


@pytest.mark.anyio
async def test_cooldown_larger_than_budget_returns_rate_limit_immediately() -> None:
    calls = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        calls += 1
        return httpx2.Response(429, headers={"Retry-After": "30"})

    settings = make_settings().model_copy(update={"request_timeout_seconds": 0.02})
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        with pytest.raises(RateLimited) as caught:
            await Action1Transport(settings, http).get_json_object("/mock")
    assert calls == 1
    assert caught.value.retry_after_seconds == 30
    disposition = failure_disposition(caught.value)
    assert disposition is not None
    assert disposition.model_dump(exclude_none=True) == {
        "category": "rate_limited",
        "retry_after": 30.0,
    }


@pytest.mark.anyio
async def test_retries_and_other_calls_share_cooldown() -> None:
    now = 0.0
    sleeps: list[float] = []
    sent: list[tuple[str, float]] = []

    async def sleep(delay: float) -> None:
        nonlocal now
        sleeps.append(delay)
        now += delay
        await anyio.sleep(0)

    gate = Action1RateLimiter(clock=lambda: now, sleep=sleep)

    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        sent.append((request.url.path.rsplit("/", 1)[-1], now))
        if len(sent) == 1:
            return httpx2.Response(429, json={"details": {"retry_after": 0.01}})
        return httpx2.Response(200, json={"ok": True})

    settings = make_settings()
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        client = Action1Transport(settings, http, request_gate=gate)

        async def read(path: str) -> None:
            assert await client.get_json_object(path) == {"ok": True}

        async with anyio.create_task_group() as group:
            group.start_soon(read, "/first")
            group.start_soon(read, "/second")
    assert len(sent) == 3
    assert all(timestamp >= 0.01 for _, timestamp in sent[1:])
    assert sleeps == [0.01]


@pytest.mark.anyio
async def test_later_call_keeps_rate_limit_while_shared_cooldown_exceeds_deadline() -> None:
    calls = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        if request.url.path.endswith("/oauth2/token") and (not True):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        return httpx2.Response(429, headers={"Retry-After": "30"})

    settings = make_settings().model_copy(update={"request_timeout_seconds": 0.02})
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        client = Action1Transport(settings, http)
        for _ in range(2):
            with pytest.raises(RateLimited) as caught:
                await client.get_json_object("/mock")
            assert caught.value.retry_after_seconds is not None
            assert 29 < caught.value.retry_after_seconds <= 30
    assert calls == 1


@pytest.mark.anyio
async def test_missing_delay_exhausts_attempts_without_inventing_advertised_delay() -> None:
    calls = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        calls += 1
        return httpx2.Response(429, json={"details": {"retry_after": "sensitive-invalid"}})

    settings = make_settings().model_copy(
        update={
            "retry_base_delay_seconds": 0.001,
            "retry_jitter_seconds": 0,
        }
    )
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        with pytest.raises(RateLimited) as caught:
            await Action1Transport(settings, http).get_json_object("/mock")
    assert calls == 3
    assert caught.value.retry_after_seconds is None
    disposition = failure_disposition(caught.value)
    assert disposition is not None and disposition.retryable
    assert "sensitive" not in str(caught.value)


@pytest.mark.anyio
async def test_new_throttle_wakes_an_existing_rolling_window_waiter() -> None:
    waiting = anyio.Event()
    throttler_sent = anyio.Event()
    sent: list[str] = []
    errors: dict[str, RateLimited] = {}

    async def sleep(delay: float) -> None:
        waiting.set()
        await anyio.sleep(delay)

    gate = Action1RateLimiter(limit=3, period_seconds=0.5, sleep=sleep)

    async def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        path = request.url.path.rsplit("/", 1)[-1]
        sent.append(path)
        if path == "throttle":
            throttler_sent.set()
            await waiting.wait()
            return httpx2.Response(429, headers={"Retry-After": "10"})
        return httpx2.Response(200, json={"ok": True})

    settings = make_settings().model_copy(update={"request_timeout_seconds": 2})
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        client = Action1Transport(settings, http, request_gate=gate)
        await client.get_json_object("/warm")

        async def read(path: str) -> None:
            if path == "/waiter":
                await throttler_sent.wait()
            with pytest.raises(RateLimited) as caught:
                await client.get_json_object(path)
            errors[path] = caught.value

        with anyio.fail_after(2):
            async with anyio.create_task_group() as group:
                group.start_soon(read, "/throttle")
                group.start_soon(read, "/waiter")

    assert sent == ["warm", "throttle"]
    assert set(errors) == {"/throttle", "/waiter"}
    for error in errors.values():
        assert error.retry_after_seconds is not None and 9 < error.retry_after_seconds <= 10
        disposition = failure_disposition(error)
        assert disposition is not None and disposition.category == "rate_limited"


@pytest.mark.anyio
async def test_local_quota_exhaustion_is_rate_limited_and_recovers_without_429() -> None:
    now = 0.0
    calls: list[str] = []
    gate = Action1RateLimiter(limit=4, period_seconds=60, clock=lambda: now)
    for _ in range(4):
        await gate.acquire()

    def respond(request: httpx2.Request) -> httpx2.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        return httpx2.Response(200, json={"ok": True})

    settings = make_settings().model_copy(update={"request_timeout_seconds": 0.03})
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        transport = Action1Transport(settings, http, request_gate=gate)
        for _ in range(3):
            with pytest.raises(RateLimited) as caught:
                await transport.get_json_object("/mock")
            disposition = failure_disposition(caught.value)
            assert disposition is not None and disposition.category == "rate_limited"
            assert disposition.retryable and disposition.retry_after is None
        assert gate.cooldown_error() is None
        assert calls == []
        now = 60
        assert await transport.get_json_object("/mock") == {"ok": True}
    assert len(calls) == 2


@pytest.mark.anyio
@pytest.mark.parametrize("phase", ["authentication-body", "get-body", "retry"])
async def test_throttle_survives_body_and_retry_deadlines(phase: str) -> None:
    from collections.abc import AsyncIterator

    class DelayedBody(httpx2.AsyncByteStream):
        closed = False

        async def __aiter__(self) -> AsyncIterator[bytes]:
            await anyio.sleep(1)
            yield b"{}"

        async def aclose(self) -> None:
            self.closed = True

    body = DelayedBody()
    attempts = 0

    async def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal attempts
        if request.url.path.endswith("/oauth2/token") and phase != "authentication-body":
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        attempts += 1
        if phase.endswith("body"):
            return httpx2.Response(429, headers={"Retry-After": "60"}, stream=body)
        if attempts == 1:
            return httpx2.Response(429, headers={"Retry-After": "0.01"})
        await anyio.sleep(1)
        return httpx2.Response(200, json={"ok": True})

    settings = make_settings().model_copy(update={"request_timeout_seconds": 0.1})
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        with pytest.raises(RateLimited) as caught:
            await Action1Transport(
                settings, http, request_gate=Action1RateLimiter()
            ).get_json_object("/mock")
    if phase.endswith("body"):
        assert body.closed
        assert caught.value.retry_after_seconds is not None
        assert 59 < caught.value.retry_after_seconds <= 60
    else:
        assert attempts == 2
        assert caught.value.retry_after_seconds == 0


@pytest.mark.anyio
async def test_local_wait_keeps_a_connection_budget() -> None:
    gate = Action1RateLimiter(limit=1, period_seconds=0.1, minimum_request_seconds=0.1)
    await gate.acquire()
    with anyio.fail_after(0.15), pytest.raises(RateLimited) as caught:
        await gate.acquire()
    assert caught.value.retry_after_seconds is None


@pytest.mark.anyio
async def test_completed_failure_after_throttle_keeps_its_own_classification() -> None:
    from action1_mcp.exceptions import UpstreamUnavailable

    responses = iter((429, 500))

    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        return httpx2.Response(next(responses), headers={"Retry-After": "0"})

    settings = make_settings()
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        with pytest.raises(UpstreamUnavailable):
            await Action1Transport(settings, http).get_json_object("/mock")


@pytest.mark.anyio
async def test_cancellation_during_429_body_preserves_shared_cooldown() -> None:
    from collections.abc import AsyncIterator

    reading = anyio.Event()
    closed = anyio.Event()

    class Body(httpx2.AsyncByteStream):
        async def __aiter__(self) -> AsyncIterator[bytes]:
            reading.set()
            await anyio.sleep_forever()
            yield b"{}"

        async def aclose(self) -> None:
            closed.set()

    calls = 0

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        if request.url.path.endswith("/oauth2/token"):
            return httpx2.Response(200, json={"access_token": "token", "expires_in": 3600})
        calls += 1
        return httpx2.Response(429, headers={"Retry-After": "60"}, stream=Body())

    settings = make_settings()
    async with httpx2.AsyncClient(
        base_url=str(settings.url), transport=versioned_api(respond)
    ) as http:
        transport = Action1Transport(settings, http)
        async with anyio.create_task_group() as group:
            group.start_soon(transport.get_json_object, "/mock")
            await reading.wait()
            group.cancel_scope.cancel()
        assert closed.is_set()
        with pytest.raises(RateLimited) as caught:
            await transport.get_json_object("/mock")
    assert calls == 1
    assert caught.value.retry_after_seconds is not None
    assert 59 < caught.value.retry_after_seconds <= 60
