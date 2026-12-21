"""MCP-owned authenticated continuation tokens with explicit call affinity."""

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from collections.abc import Generator, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Annotated, Literal, cast

from mcp.server.mcpserver.context import Context
from pydantic import ConfigDict, Field, JsonValue, TypeAdapter, ValidationError
from pydantic_core import to_jsonable_python

from action1_mcp.pagination import ImpactContinuation, UpdateContinuation

_CURSOR_VERSION = 1
_CURSOR_KEY_BYTES = 32
_CURSOR_KEY = secrets.token_bytes(_CURSOR_KEY_BYTES)
_PAGINATION_ARGUMENTS = frozenset({"cursor", "limit"})
type CursorPosition = UpdateContinuation | ImpactContinuation
type CursorPayload = (
    tuple[Literal[1], Annotated[int, Field(ge=0)]]
    | tuple[Literal[2], Annotated[CursorPosition, Field(discriminator="kind")]]
)
_BOUND_CURSOR_PAYLOAD = TypeAdapter[CursorPayload](CursorPayload, config=ConfigDict(strict=True))


@dataclass(frozen=True)
class CursorCodec:
    affinity: bytes

    @classmethod
    def for_call(cls, tool_name: str, arguments: Mapping[str, object]) -> CursorCodec:
        stable_arguments = _without_pagination(cast(JsonValue, to_jsonable_python(arguments)))
        canonical = json.dumps(
            [tool_name, stable_arguments],
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        return cls(hashlib.sha256(canonical).digest())

    @classmethod
    def for_context(cls, context: Context[object, object]) -> CursorCodec:
        bound = _REQUEST_CURSOR.get()
        if bound is None or bound[0] is not context:
            raise RuntimeError("No validated cursor context for this request")
        return bound[1]

    @classmethod
    @contextmanager
    def bind_call(
        cls,
        tool_name: str,
        arguments: Mapping[str, object],
        context: Context[object, object] | None,
    ) -> Generator[None]:
        """Use one codec for validation and execution of the SDK-validated call."""
        with _REQUEST_CURSOR.set((context, cls.for_call(tool_name, arguments))):
            yield

    def encode(self, offset: int | None) -> str | None:
        if offset is None:
            return None
        if offset < 0:
            raise ValueError("continuation offset must not be negative")
        return self._encode([_CURSOR_VERSION, offset])

    def encode_position(self, position: CursorPosition | None) -> str | None:
        return self._encode([2, position.model_dump()]) if position is not None else None

    def _encode(self, value: object) -> str:
        payload = json.dumps(value, separators=(",", ":")).encode()
        signature = hmac.digest(_CURSOR_KEY, self.affinity + payload, "sha256")
        return f"{_encode_base64(payload)}.{_encode_base64(signature)}"

    def decode(self, cursor: str | None) -> int:
        if cursor is None:
            return 0
        position = self._decode(cursor)[1]
        if not isinstance(position, int):
            raise ValueError("cursor has an incompatible continuation kind")
        return position

    def decode_updates(self, cursor: str | None) -> UpdateContinuation:
        if cursor is None:
            return UpdateContinuation()
        position = self._decode(cursor)[1]
        if not isinstance(position, UpdateContinuation):
            raise ValueError("cursor has an incompatible continuation kind")
        return position

    def decode_impact(self, cursor: str | None) -> ImpactContinuation:
        if cursor is None:
            return ImpactContinuation()
        position = self._decode(cursor)[1]
        if not isinstance(position, ImpactContinuation) or (
            position.fingerprint is None
            and (position.cve_offset is not None or position.endpoints_done)
        ):
            raise ValueError("cursor has an incompatible continuation kind")
        return position

    def validate(self, cursor: str, *, tool_name: str) -> None:
        if tool_name == "action1_list_missing_updates":
            self.decode_updates(cursor)
        elif tool_name == "action1_get_update_impact":
            self.decode_impact(cursor)
        else:
            self.decode(cursor)

    def _decode(self, cursor: str) -> CursorPayload:
        try:
            payload_text, separator, signature_text = cursor.partition(".")
            if not separator:
                raise ValueError("cursor is not integrity protected")
            payload = _decode_base64(payload_text)
            signature = _decode_base64(signature_text)
            expected = hmac.digest(_CURSOR_KEY, self.affinity + payload, "sha256")
            if not hmac.compare_digest(signature, expected):
                raise ValueError("cursor signature is invalid")
            return _BOUND_CURSOR_PAYLOAD.validate_json(payload)
        except (ValueError, TypeError, binascii.Error, ValidationError) as error:
            raise ValueError("cursor is invalid or does not match this tool call") from error


_REQUEST_CURSOR: ContextVar[tuple[Context[object, object] | None, CursorCodec] | None] = ContextVar(
    "action1_request_cursor", default=None
)


def cursor_values(arguments: Mapping[str, object]) -> Iterator[str]:
    def visit(value: JsonValue) -> Iterator[str]:
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "cursor" and isinstance(item, str):
                    yield item
                else:
                    yield from visit(item)
        elif isinstance(value, list):
            for item in value:
                yield from visit(item)

    yield from visit(cast(JsonValue, to_jsonable_python(arguments)))


def _without_pagination(value: JsonValue) -> JsonValue:
    if isinstance(value, dict):
        return {
            key: _without_pagination(item)
            for key, item in value.items()
            if key not in _PAGINATION_ARGUMENTS
        }
    if isinstance(value, list):
        return [_without_pagination(item) for item in value]
    return value


def _encode_base64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def _decode_base64(value: str) -> bytes:
    padded_value = value + "=" * (-len(value) % 4)
    decoded = base64.b64decode(padded_value, altchars=b"-_", validate=True)
    if _encode_base64(decoded) != value:
        raise binascii.Error("noncanonical cursor encoding")
    return decoded
