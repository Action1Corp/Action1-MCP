"""Bounded decoded HTTP bodies for authentication, success, and failure responses."""

import zlib
from collections.abc import Mapping
from typing import cast

import httpx2

from action1_mcp.action1_api.throttle_evidence import observe_response
from action1_mcp.exceptions import InvalidUpstreamResponse, OversizedPage
from action1_mcp.limits import (
    MAX_HTTP_BYTES,
    MAX_SOURCE_MEMBERS,
    MAX_SOURCE_TEXT,
    NodeLimitExceeded,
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
        limit = params.get("limit") if params else None

        def check_size(size: int) -> None:
            if size > MAX_HTTP_BYTES:
                if response.status_code == 200 and isinstance(limit, int) and limit > 1:
                    raise OversizedPage("Action1 page exceeds its byte budget")
                raise InvalidUpstreamResponse("Action1 response exceeds its byte budget")

        def append(chunk: bytes) -> None:
            check_size(len(body) + len(chunk))
            body.extend(chunk)

        if response.is_stream_consumed:
            append(response.content)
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
                    check_size(encoded_bytes)
                    if decoder is None:
                        append(chunk)
                    else:
                        while chunk:
                            append(decoder.decompress(chunk, MAX_HTTP_BYTES - len(body) + 1))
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


def _decode_json(response: httpx2.Response) -> object:
    try:
        return response.json()
    except ValueError, RecursionError:
        raise InvalidUpstreamResponse("Action1 response is not valid JSON") from None


def response_object(
    response: httpx2.Response,
    *,
    node_error: type[InvalidUpstreamResponse] = InvalidUpstreamResponse,
) -> object:
    """Decode bounded JSON and reject excessive structure before wire-model construction."""
    payload = _decode_json(response)
    try:
        validate_structure(payload, text_limit=MAX_SOURCE_TEXT, member_limit=MAX_SOURCE_MEMBERS)
    except NodeLimitExceeded:
        raise node_error("Action1 response exceeds its JSON contract") from None
    except ValueError:
        raise InvalidUpstreamResponse("Action1 response exceeds its JSON contract") from None
    return payload


def response_page(response: httpx2.Response) -> tuple[dict[str, object], int]:
    """Bound the envelope and complete rows, preserving the original page size."""
    value = _decode_json(response)
    if not isinstance(value, dict):
        raise InvalidUpstreamResponse("Action1 response must be a page object")
    payload = cast(dict[str, object], value)
    rows = payload.get("items")
    if not isinstance(rows, list):
        raise InvalidUpstreamResponse("Action1 page must contain an array of rows")
    items = cast(list[object], rows)
    count = len(items)
    if len(payload) > MAX_SOURCE_MEMBERS or count > MAX_SOURCE_MEMBERS:
        raise InvalidUpstreamResponse("Action1 page exceeds its collection budget")
    try:
        remaining = validate_structure(
            {**payload, "items": []}, text_limit=MAX_SOURCE_TEXT, member_limit=MAX_SOURCE_MEMBERS
        )
        for index, row in enumerate(items):
            try:
                remaining = validate_structure(
                    row,
                    text_limit=MAX_SOURCE_TEXT,
                    member_limit=MAX_SOURCE_MEMBERS,
                    depth=2,
                    node_limit=remaining,
                )
            except NodeLimitExceeded:
                if index == 0:
                    raise
                del items[index:]
                break
    except ValueError:
        raise InvalidUpstreamResponse("Action1 response exceeds its JSON contract") from None
    return payload, count
