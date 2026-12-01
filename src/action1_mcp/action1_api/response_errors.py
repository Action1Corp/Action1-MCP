"""Translate Action1 HTTP failures into stable domain exceptions."""

from math import isfinite
from typing import cast

import httpx2

from action1_mcp.exceptions import (
    Action1ObjectNotFound,
    Action1RequestRejected,
    AuthenticationFailed,
    InvalidAction1Request,
    PermissionDenied,
    RateLimited,
    UpstreamUnavailable,
)


def raise_for_action1_error(response: httpx2.Response) -> None:
    """Raise the domain exception corresponding to an unsuccessful response."""
    if response.status_code == 401:
        raise AuthenticationFailed("Action1 rejected the configured credentials")
    if response.status_code == 403:
        raise PermissionDenied("Action1 denied the requested operation")
    if response.status_code in {400, 422}:
        raise InvalidAction1Request("Action1 rejected the request")
    if response.status_code == 404:
        raise Action1ObjectNotFound("Action1 object was not found")
    if response.status_code == 429:
        raise RateLimited(response_retry_after_seconds(response), upstream=True)
    if response.status_code >= 500:
        raise UpstreamUnavailable("Action1 API is unavailable")
    if response.status_code >= 300:
        raise Action1RequestRejected("Action1 rejected the request")


def parse_retry_after_seconds(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        seconds = float(value)
    except ValueError, RecursionError:
        return None
    return seconds if isfinite(seconds) and seconds >= 0 else None


def response_retry_after_seconds(response: httpx2.Response) -> float | None:
    """Read a numeric header delay, falling back to Action1's documented JSON field."""
    header_delay = parse_retry_after_seconds(response.headers.get("Retry-After"))
    if header_delay is not None:
        return header_delay
    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    details = cast(dict[str, object], payload).get("details")
    if not isinstance(details, dict):
        return None
    delay = cast(dict[str, object], details).get("retry_after")
    if type(delay) not in {str, int, float}:
        return None
    return parse_retry_after_seconds(str(delay))
