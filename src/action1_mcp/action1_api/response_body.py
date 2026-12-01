"""Bounded decoded HTTP bodies for authentication, success, and failure responses."""

import zlib
from collections.abc import Mapping

import httpx2

from action1_mcp.action1_api.throttle_evidence import observe_response
from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.limits import (
    MAX_HTTP_BYTES,
    MAX_SOURCE_MEMBERS,
    MAX_SOURCE_TEXT,
    validate_structure,
)


async def bounded_response(
    client: httpx2.AsyncClient,
    method: str,
    path: str,
    *,
    params: Mapping[str, str | int | float | bool | None] | None = None,
    headers: Mapping[str, str] | None = None,
    data: Mapping[str, str] | None = None,
) -> httpx2.Response:
    """Close every stream, enforcing the decoded-byte limit before JSON materialization."""
    request_headers = {"Accept-Encoding": "gzip, deflate", **(headers or {})}
    async with client.stream(
        method, path, params=params, headers=request_headers, data=data
    ) as response:
        observe_response(response)
        body = bytearray()
        if response.is_stream_consumed:
            _append_body(body, response.content)
        else:
            encoding = response.headers.get("content-encoding", "identity").lower().strip()
            if encoding not in {"identity", "gzip", "deflate"}:
                raise InvalidUpstreamResponse("Action1 response has unsupported content encoding")
            window = zlib.MAX_WBITS + 16 if encoding == "gzip" else zlib.MAX_WBITS
            decoder = None if encoding == "identity" else zlib.decompressobj(window)
            encoded_bytes = 0
            try:
                async for chunk in response.aiter_raw():
                    encoded_bytes += len(chunk)
                    if encoded_bytes > MAX_HTTP_BYTES:
                        raise InvalidUpstreamResponse("Action1 response exceeds its byte budget")
                    if decoder is None:
                        _append_body(body, chunk)
                    else:
                        while chunk:
                            _append_body(
                                body, decoder.decompress(chunk, MAX_HTTP_BYTES - len(body) + 1)
                            )
                            chunk = decoder.unused_data
                            if chunk:
                                decoder = zlib.decompressobj(window)
                if decoder is not None and not decoder.eof:
                    raise InvalidUpstreamResponse("Action1 compressed response is incomplete")
            except zlib.error:
                raise InvalidUpstreamResponse("Action1 compressed response is invalid") from None
        result = httpx2.Response(
            response.status_code,
            headers={
                key: value
                for key, value in response.headers.items()
                if key.lower() not in {"content-encoding", "content-length"}
            },
            content=bytes(body),
            request=response.request,
        )
        observe_response(result, complete=True)
        return result


def _append_body(body: bytearray, chunk: bytes) -> None:
    if len(body) + len(chunk) > MAX_HTTP_BYTES:
        raise InvalidUpstreamResponse("Action1 response exceeds its byte budget")
    body.extend(chunk)


def response_object(response: httpx2.Response) -> object:
    """Decode bounded JSON and reject excessive structure before wire-model construction."""
    try:
        payload: object = response.json()
    except ValueError, RecursionError:
        raise InvalidUpstreamResponse("Action1 response is not valid JSON") from None
    try:
        validate_structure(payload, text_limit=MAX_SOURCE_TEXT, member_limit=MAX_SOURCE_MEMBERS)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 response exceeds its JSON contract") from None
    return payload
