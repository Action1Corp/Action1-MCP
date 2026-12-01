"""Public input scalars and safe validation feedback."""

from typing import Annotated

from pydantic import AfterValidator, BaseModel, BeforeValidator, ConfigDict, Field
from pydantic_core import PydanticCustomError

from action1_mcp.limits import MAX_INPUT_TEXT

NonBlank = Annotated[
    str, Field(min_length=1, max_length=MAX_INPUT_TEXT, pattern=r"\S"), AfterValidator(str.strip)
]
OptionalNonBlank = NonBlank | None


def _json_integer(value: object) -> object:
    if value is not None and type(value) not in (int, float):
        raise PydanticCustomError("int_type", "Input should be an integer")
    return value


JSON_INTEGER = BeforeValidator(_json_integer)


class InputIssue(BaseModel):
    """A declared field and its safe input requirement, without rejected values."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str
    requirement: str
