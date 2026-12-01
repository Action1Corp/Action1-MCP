"""Anonymous, fail-closed discovery of supported Action1 API routes."""

from collections.abc import Awaitable, Callable
from typing import Literal, cast

import httpx2

from action1_mcp.action1_api.response_body import response_object
from action1_mcp.exceptions import InvalidUpstreamResponse

type ApiVersion = Literal["3.0", "4.0"]


async def discover_version(
    probe: Callable[[ApiVersion], Awaitable[httpx2.Response]],
) -> ApiVersion:
    """Prefer v4; only its missing route permits a separate v3 identity probe."""
    for version in ("4.0", "3.0"):
        response = await probe(version)
        if response.status_code == 404 and version == "4.0":
            continue
        if response.status_code == 401:
            decoded = response_object(response)
            payload = cast(dict[str, object], decoded) if isinstance(decoded, dict) else {}
            if (
                payload.get("type") == "Error"
                and payload.get("status") == 401
                and all(
                    isinstance(payload.get(field), str)
                    for field in ("id", "developer_message", "user_message")
                )
            ):
                return version
        raise InvalidUpstreamResponse("Action1 API version could not be determined")
    raise InvalidUpstreamResponse("Action1 API version could not be determined")
