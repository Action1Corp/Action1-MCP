"""OAuth access-token acquisition and in-memory token caching."""

import re
import time
from collections.abc import Mapping

import anyio
import httpx2
from pydantic import SecretStr

from action1_mcp.action1_api.generated.models import ApiTokenRequest
from action1_mcp.action1_api.generated.operations import token as request_token
from action1_mcp.action1_api.rate_limit import RequestGate
from action1_mcp.action1_api.response_body import bounded_response, response_object
from action1_mcp.action1_api.response_errors import raise_for_action1_error
from action1_mcp.exceptions import (
    AuthenticationFailed,
    InvalidUpstreamResponse,
    UpstreamUnavailable,
)


class Action1AccessTokenProvider:
    """Provide cached Action1 OAuth tokens safely across concurrent requests."""

    _EXPIRY_SAFETY_MARGIN_SECONDS = 60.0

    def __init__(
        self,
        http_client: httpx2.AsyncClient,
        client_id: str,
        client_secret: SecretStr,
        request_gate: RequestGate | None = None,
        *,
        api_base_url: str | None = None,
    ) -> None:
        self._http_client = http_client
        self._client_id = client_id
        self._client_secret = client_secret
        self._request_gate = request_gate
        self._api_base_url = api_base_url
        self._access_token: str | None = None
        self._expires_at = 0.0
        self._lock = anyio.Lock()

    async def get_access_token(self) -> str:
        """Return a usable token, authenticating once when the cache is stale."""
        if self._has_usable_token():
            return self._require_access_token()

        async with self._lock:
            if self._has_usable_token():
                return self._require_access_token()

            if self._request_gate is not None:
                await self._request_gate.acquire()
            token = await request_token(
                self,
                body=ApiTokenRequest(
                    client_id=self._client_id,
                    client_secret=self._client_secret.get_secret_value(),
                ),
            )

            if (
                re.fullmatch(r"[A-Za-z0-9\-._~+/]+=*", token.access_token) is None
                or token.expires_in <= 0
            ):
                raise InvalidUpstreamResponse("Action1 response violates its documented contract")
            self._access_token = token.access_token
            usable_lifetime = max(
                0.0,
                token.expires_in - self._EXPIRY_SAFETY_MARGIN_SECONDS,
            )
            self._expires_at = time.monotonic() + usable_lifetime
            return token.access_token

    async def post_form_object(self, path: str, *, data: Mapping[str, str]) -> object:
        """Send the generated OAuth form under the provider's request policy."""
        try:
            url = self._api_base_url + path if self._api_base_url is not None else path
            response = await bounded_response(self._http_client, "POST", url, data=data)
        except httpx2.TransportError:
            raise UpstreamUnavailable("Action1 authentication connection failed") from None
        if response.status_code == 400:
            raise AuthenticationFailed("Action1 rejected the configured credentials")
        raise_for_action1_error(response)
        return response_object(response)

    async def invalidate_access_token(self, rejected_access_token: str) -> None:
        """Discard a rejected token without clearing a newer concurrent refresh."""
        async with self._lock:
            if self._access_token == rejected_access_token:
                self._access_token = None
                self._expires_at = 0.0

    def _has_usable_token(self) -> bool:
        return self._access_token is not None and time.monotonic() < self._expires_at

    def _require_access_token(self) -> str:
        if self._access_token is None:
            raise RuntimeError("access token cache is unexpectedly empty")
        return self._access_token
