"""Shared public evidence field limits, independent of Action1 wire contracts."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, JsonValue, field_validator

from action1_mcp.limits import MAX_EVIDENCE_MEMBERS, MAX_EVIDENCE_TEXT, validate_structure

type Text = Annotated[str, Field(max_length=MAX_EVIDENCE_TEXT)]


def _bound_schema(schema: dict[str, JsonValue]) -> None:
    def visit(node: JsonValue) -> None:
        if isinstance(node, dict):
            if node.get("type") == "array":
                existing = node.get("maxItems")
                node["maxItems"] = (
                    min(existing, MAX_EVIDENCE_MEMBERS)
                    if isinstance(existing, int)
                    else MAX_EVIDENCE_MEMBERS
                )
            if node.get("type") == "object" and isinstance(node.get("additionalProperties"), dict):
                node["maxProperties"] = MAX_EVIDENCE_MEMBERS
            for child in tuple(node.values()):
                visit(child)
        elif isinstance(node, list):
            for child in node:
                visit(child)

    visit(schema)


class BoundedModel(BaseModel):
    """Reject oversized public fields rather than silently changing evidence."""

    model_config = ConfigDict(str_max_length=MAX_EVIDENCE_TEXT, json_schema_extra=_bound_schema)

    @field_validator("*", mode="before")
    @classmethod
    def validate_field_budget(_cls, value: object) -> object:
        validate_structure(value, text_limit=MAX_EVIDENCE_TEXT, member_limit=MAX_EVIDENCE_MEMBERS)
        return value
