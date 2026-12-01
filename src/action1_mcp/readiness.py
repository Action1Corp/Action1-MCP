from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Literal

import anyio
from anyio.abc import TaskGroup

from action1_mcp.exceptions import (
    Action1MCPError,
    RateLimited,
    ReadinessValidationFailed,
    UpstreamUnavailable,
)

ReadinessStatus = Literal["pending", "ready", "retryable", "failed", "stopping"]


@dataclass
class _ReadinessAttempt:
    completed: anyio.Event
    status: ReadinessStatus = "pending"
    failure: Action1MCPError | None = None


class ReadinessGate:
    def __init__(self, validate: Callable[[], Awaitable[None]]) -> None:
        self._validate = validate
        self._attempt = _ReadinessAttempt(anyio.Event())
        self._task_group: TaskGroup | None = None
        self._lock = anyio.Lock()
        self._protocol_accepted = anyio.Event()

    def accept_protocol(self) -> None:
        self._protocol_accepted.set()

    def start(self, task_group: TaskGroup) -> None:
        self._task_group = task_group
        task_group.start_soon(self._run, self._attempt)

    @asynccontextmanager
    async def running(self) -> AsyncGenerator[None]:
        async with anyio.create_task_group() as task_group:
            self.start(task_group)
            try:
                yield
            finally:
                self.stop()
                task_group.cancel_scope.cancel()

    def stop(self) -> None:
        self._attempt.status = "stopping"

    async def wait(self) -> None:
        async with self._lock:
            attempt = self._attempt
            if attempt.status == "ready":
                return
            if attempt.status == "failed" and attempt.failure is not None:
                raise attempt.failure
            if attempt.status == "stopping":
                raise _stopped_error()
            if attempt.status == "retryable":
                attempt = self._start_replacement_attempt()
        await attempt.completed.wait()
        if attempt.status == "ready":
            return
        if attempt.failure is not None:
            raise attempt.failure
        raise _stopped_error()

    def _start_replacement_attempt(self) -> _ReadinessAttempt:
        if self._task_group is None:
            raise RuntimeError("readiness validation task group is not running")
        attempt = _ReadinessAttempt(anyio.Event())
        self._attempt = attempt
        self._task_group.start_soon(self._run, attempt)
        return attempt

    async def _run(self, attempt: _ReadinessAttempt) -> None:
        try:
            await self._protocol_accepted.wait()
            await self._validate()
        except (RateLimited, UpstreamUnavailable) as error:
            _fail_attempt(attempt, "retryable", error)
        except Action1MCPError as error:
            _fail_attempt(attempt, "failed", error)
        except Exception:
            _fail_attempt(
                attempt,
                "failed",
                ReadinessValidationFailed("Action1 readiness validation failed"),
            )
        else:
            _succeed_attempt(attempt)
        finally:
            attempt.completed.set()


def _fail_attempt(
    attempt: _ReadinessAttempt,
    status: Literal["retryable", "failed"],
    failure: Action1MCPError,
) -> None:
    if attempt.status == "pending":
        attempt.failure = failure
        attempt.status = status


def _succeed_attempt(attempt: _ReadinessAttempt) -> None:
    if attempt.status == "pending":
        attempt.status = "ready"


def _stopped_error() -> ReadinessValidationFailed:
    return ReadinessValidationFailed("Action1 readiness validation stopped during session shutdown")
