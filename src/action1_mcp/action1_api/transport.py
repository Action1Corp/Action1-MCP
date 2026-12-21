"""Authenticated HTTP access to the Action1 API."""

import logging
import os
import posixpath
import random
import ssl
from collections.abc import Callable, Mapping
from typing import cast
from urllib.parse import urlsplit
from uuid import uuid4

import anyio
import certifi
import httpx2

from action1_mcp.action1_api import compatibility_v4
from action1_mcp.action1_api.authentication import Action1AccessTokenProvider
from action1_mcp.action1_api.rate_limit import Action1RateLimiter, RequestGate
from action1_mcp.action1_api.response_body import bounded_response, response_object, response_page
from action1_mcp.action1_api.response_errors import (
    raise_for_action1_error,
    response_retry_after_seconds,
)
from action1_mcp.action1_api.throttle_evidence import capture_throttling
from action1_mcp.action1_api.versions import ApiVersion, enterprise_version
from action1_mcp.config import Settings
from action1_mcp.exceptions import (
    Action1MCPError,
    InvalidRequestPath,
    InvalidUpstreamResponse,
    OversizedObject,
    RateLimited,
    UpstreamUnavailable,
)

_RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})
logger = logging.getLogger(__name__)


class Action1Transport:
    """Send authenticated requests and decode Action1 JSON object responses."""

    def __init__(
        self,
        settings: Settings,
        http_client: httpx2.AsyncClient | None = None,
        *,
        request_gate: RequestGate | None = None,
    ) -> None:
        timeout = httpx2.Timeout(
            connect=settings.connect_timeout_seconds,
            read=settings.read_timeout_seconds,
            write=settings.write_timeout_seconds,
            pool=settings.pool_timeout_seconds,
        )
        self._http_client = http_client or httpx2.AsyncClient(
            base_url=str(settings.url),
            timeout=timeout,
            follow_redirects=False,
            verify=_tls_context(),
        )
        self._owns_http_client = http_client is None
        self._request_gate = request_gate or Action1RateLimiter(
            minimum_request_seconds=settings.connect_timeout_seconds
        )
        self._total_deadline_seconds = settings.request_timeout_seconds
        self._max_attempts = settings.get_max_attempts
        self._retry_base_delay_seconds = settings.retry_base_delay_seconds
        self._retry_max_delay_seconds = settings.retry_max_delay_seconds
        self._retry_jitter_seconds = settings.retry_jitter_seconds
        self._api_root = f"{settings.url}api/"
        self._version: ApiVersion | None = None
        self._version_lock = anyio.Lock()
        self._token_provider = Action1AccessTokenProvider(
            self._http_client,
            settings.client_id,
            settings.client_secret,
            self._request_gate,
            api_base_url=self._api_root + "3.0",
        )

    @property
    def api_base_url(self) -> str:
        """Return the selected non-secret API base after discovery."""
        if self._version is None:
            raise RuntimeError("Action1 API version has not been discovered")
        return self._api_root + self._version

    async def _select_api(self, request_ref: str) -> None:
        async with self._version_lock:
            if self._version is not None:
                return

            response = await self._send_get(
                self._api_root + "4.0/enterprise",
                query=None,
                request_ref=request_ref,
                allow_missing=True,
            )
            self._version = enterprise_version(response)

    async def close(self) -> None:
        """Close the internally created HTTP client, if this instance owns it."""
        if self._owns_http_client:
            await self._http_client.aclose()

    async def get_json_object(
        self,
        path: str,
        *,
        query: Mapping[str, str | int | float | bool | None] | None = None,
    ) -> dict[str, object]:
        """GET one endpoint and require its response body to be a JSON object."""

        def decode(response: httpx2.Response) -> dict[str, object]:
            payload = response_object(response, node_error=OversizedObject)
            if not isinstance(payload, dict):
                raise InvalidUpstreamResponse("Action1 response must be a JSON object")
            return self._compatible_payload(path, cast(dict[str, object], payload))

        return await self._get(path, query, decode)

    async def get_json_page(
        self, path: str, *, query: Mapping[str, str | int | float | bool | None] | None = None
    ) -> tuple[dict[str, object], int]:
        """GET an inventory page and preserve its source row count."""

        def decode(response: httpx2.Response) -> tuple[dict[str, object], int]:
            payload, count = response_page(response)
            return self._compatible_payload(path, payload), count

        return await self._get(path, query, decode)

    def _compatible_payload(self, path: str, payload: dict[str, object]) -> dict[str, object]:
        if self._version == "4.0":
            return compatibility_v4.response_payload(path, payload)
        return payload

    async def _get[T](
        self,
        path: str,
        query: Mapping[str, str | int | float | bool | None] | None,
        decode: Callable[[httpx2.Response], T],
    ) -> T:
        _validate_relative_api_path(path)
        request_ref = str(uuid4())
        with capture_throttling(self._request_gate) as throttle:
            try:
                try:
                    with anyio.fail_after(self._total_deadline_seconds):
                        response = await self._send_authenticated_get(
                            path,
                            query=query,
                            request_ref=request_ref,
                        )
                        return decode(response)
                except (TimeoutError, UpstreamUnavailable) as error:
                    if failure := throttle.failure():
                        raise failure from error
                    if isinstance(error, TimeoutError):
                        raise UpstreamUnavailable(
                            "Action1 request exceeded its total deadline"
                        ) from error
                    raise
            except Action1MCPError as error:
                if isinstance(error, RateLimited) and error.upstream:
                    # Authentication can also be throttled and shares this admission gate.
                    self._request_gate.defer(
                        error.retry_after_seconds
                        if error.retry_after_seconds is not None
                        else self._retry_delay(0),
                        advertised=error.retry_after_seconds is not None,
                    )
                logger.error(
                    "Action1 GET failed",
                    extra={
                        "error_category": type(error).__name__,
                        "operation": "GET",
                        "request_ref": request_ref,
                    },
                )
                raise

    async def _send_authenticated_get(
        self,
        path: str,
        *,
        query: Mapping[str, str | int | float | bool | None] | None,
        request_ref: str,
    ) -> httpx2.Response:
        await self._select_api(request_ref)
        if self._version == "4.0":
            query = compatibility_v4.request_query(path, query)
        return await self._send_get(self.api_base_url + path, query=query, request_ref=request_ref)

    async def _send_get(
        self,
        path: str,
        *,
        query: Mapping[str, str | int | float | bool | None] | None,
        request_ref: str,
        allow_missing: bool = False,
    ) -> httpx2.Response:
        reauthenticated = False
        last_transport_error: httpx2.TransportError | None = None
        attempt = 0
        while attempt < self._max_attempts:
            access_token = await self._token_provider.get_access_token()
            await self._request_gate.acquire()
            try:
                response = await bounded_response(
                    self._http_client,
                    "GET",
                    path,
                    params=query,
                    headers={"Authorization": f"Bearer {access_token}"},
                )
            except httpx2.TransportError as error:
                last_transport_error = error
                if attempt + 1 == self._max_attempts:
                    break
                logger.warning(
                    "Retrying Action1 GET after transport failure",
                    extra={
                        "attempt": attempt + 1,
                        "error_category": type(error).__name__,
                        "request_ref": request_ref,
                    },
                )
                await anyio.sleep(self._retry_delay(attempt))
                attempt += 1
                continue

            if allow_missing and response.status_code == 404:
                return response
            if response.status_code == 401 and not reauthenticated:
                reauthenticated = True
                await self._token_provider.invalidate_access_token(access_token)
                # One authorization replay is independent of the transient-attempt budget.
                continue
            if response.status_code == 429:
                retry_after = response_retry_after_seconds(response)
                delay = retry_after if retry_after is not None else self._retry_delay(attempt)
                self._request_gate.defer(delay, advertised=retry_after is not None)
                remaining = anyio.current_effective_deadline() - anyio.current_time()
                if attempt + 1 == self._max_attempts or delay >= remaining:
                    raise RateLimited(retry_after, upstream=True)
            if response.status_code in _RETRYABLE_STATUS_CODES and attempt + 1 < self._max_attempts:
                logger.warning(
                    "Retrying Action1 GET after transient response",
                    extra={
                        "attempt": attempt + 1,
                        "status_code": response.status_code,
                        "request_ref": request_ref,
                    },
                )
                # The shared gate waits for a 429 cooldown before the next admission.
                if response.status_code != 429:
                    await anyio.sleep(self._retry_delay(attempt))
                attempt += 1
                continue
            raise_for_action1_error(response)
            return response

        if last_transport_error is not None:
            raise UpstreamUnavailable("Action1 API connection failed") from last_transport_error
        raise UpstreamUnavailable("Action1 API request exhausted its retry budget")

    def _retry_delay(self, attempt: int) -> float:
        backoff = min(
            self._retry_max_delay_seconds,
            self._retry_base_delay_seconds * (2**attempt),
        )
        return backoff + random.random() * self._retry_jitter_seconds  # noqa: S311


def _tls_context() -> ssl.SSLContext:
    if cafile := os.environ.get("SSL_CERT_FILE"):
        return ssl.create_default_context(cafile=cafile)
    if capath := os.environ.get("SSL_CERT_DIR"):
        return ssl.create_default_context(capath=capath)
    return ssl.create_default_context(cafile=certifi.where())


def _validate_relative_api_path(path: str) -> None:
    parsed = urlsplit(path)
    if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
        raise InvalidRequestPath(
            "Action1 request path must be a relative API path without query data"
        )
    if not path.startswith("/") or path.startswith("//") or posixpath.normpath(path) != path:
        raise InvalidRequestPath("Action1 request path must stay within the configured API prefix")
