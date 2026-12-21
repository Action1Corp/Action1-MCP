"""Shared transport interfaces and sanitized generated-response validation."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Generic, Protocol, TypeVar

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError

from action1_mcp.exceptions import InvalidUpstreamResponse

ACTION1_TIMESTAMP_FORMAT = "%Y-%m-%d_%H-%M-%S"


class WireModel(BaseModel):
    """Strict validation policy shared by generated Action1 wire objects."""

    model_config = ConfigDict(strict=True, populate_by_name=True, allow_inf_nan=False)


class JsonObjectReader(Protocol):
    """Authenticated GET transport with shared request policy."""

    async def get_json_object(
        self, path: str, *, query: Mapping[str, str | int | float | bool | None] | None = None
    ) -> dict[str, object]: ...


PageT = TypeVar("PageT", covariant=True)


@dataclass(frozen=True, slots=True)
class PagePrefix(Generic[PageT]):  # noqa: UP046
    """A validated page and its original row count before local resource limits."""

    page: PageT
    source_count: int


class JsonPageReader(Protocol):
    """Read a complete prefix of an inventory response under the source limits."""

    async def get_json_page(
        self, path: str, *, query: Mapping[str, str | int | float | bool | None] | None = None
    ) -> tuple[dict[str, object], int]: ...


class FormObjectWriter(Protocol):
    """OAuth form transport under the existing provider's admission and deadline."""

    async def post_form_object(self, path: str, *, data: Mapping[str, str]) -> object: ...


def validate_response[T: BaseModel](payload: object, model: type[T] | TypeAdapter[T]) -> T:
    """Validate a generated response without disclosing upstream values."""
    try:
        if isinstance(model, TypeAdapter):
            return model.validate_python(payload)
        return model.model_validate(payload)
    except ValidationError:
        raise InvalidUpstreamResponse(
            "Action1 response does not match the documented contract"
        ) from None
