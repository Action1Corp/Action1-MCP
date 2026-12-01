from collections.abc import Awaitable, Callable, Iterator, Mapping
from typing import Protocol, TypeVar

from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, JsonValue, ValidationError

from action1_mcp.mcp_models.inputs import InputIssue

MAX_INPUT_ISSUES = 5
MAX_INPUT_FIELD_DEPTH = 8
MAX_INPUT_REQUIREMENT_LENGTH = 400


class CallerInputError(Exception):
    pass


RequestValidator = Callable[[Mapping[str, object]], None]
ToolFunction = TypeVar("ToolFunction", bound=Callable[..., Awaitable[object]])


class RequestFields(BaseModel):
    model_config = ConfigDict(extra="ignore", strict=True)


def typed_request_validator[T: RequestFields](
    model: type[T], validate: Callable[[T], None]
) -> RequestValidator:
    def validate_arguments(arguments: Mapping[str, object]) -> None:
        validate(model.model_validate(arguments))

    return validate_arguments


class ToolServer(Protocol):
    def register(
        self,
        *,
        name: str,
        title: str,
        annotations: ToolAnnotations,
        validate_request: RequestValidator | None = None,
    ) -> Callable[[ToolFunction], ToolFunction]: ...


def declared_input_issue(
    schema: Mapping[str, JsonValue], path: tuple[str | int, ...], constraint: str
) -> InputIssue:
    """Describe input failure using declared schema metadata only."""
    names, rules = _field_rules(schema, path)
    field = ".".join(names[:MAX_INPUT_FIELD_DEPTH]).replace(".[]", "[]") or "$"
    if not names or constraint in {"extra_forbidden", "additionalProperties"}:
        declared = dict.fromkeys(key for rule in rules for key in _properties(rule))
        return InputIssue(
            field=field, requirement="Use only declared fields: " + ", ".join(declared) + "."
        )
    requirement = "Follow this field's declared input schema."
    for codes, key, label in (
        ({"greater_than_equal", "minimum"}, "minimum", "Minimum"),
        ({"less_than_equal", "maximum"}, "maximum", "Maximum"),
        ({"string_too_short", "minLength"}, "minLength", "Minimum length"),
        ({"string_too_long", "maxLength"}, "maxLength", "Maximum length"),
        ({"too_short", "minItems"}, "minItems", "Minimum items"),
        ({"too_long", "maxItems"}, "maxItems", "Maximum items"),
    ):
        values = [rule[key] for rule in rules if key in rule]
        if constraint in codes and values:
            requirement = f"{label}: {values[0]}."
            break
    else:
        if constraint in {"missing", "required"}:
            requirement = "Required field."
        elif constraint in {"literal_error", "enum", "const", "union_tag_invalid"}:
            values: list[JsonValue] = []
            for rule in rules:
                choices = rule.get("enum", [])
                if isinstance(choices, list):
                    values.extend(choices)
                if "const" in rule:
                    values.append(rule["const"])
            if values:
                requirement = "Choose: " + ", ".join(dict.fromkeys(str(v) for v in values)) + "."
        elif constraint in {"string_pattern_mismatch", "pattern", "format"}:
            requirement = "Use the declared format and a nonblank value."
        elif constraint.endswith(("_type", "_parsing")) or constraint == "type":
            types = sorted({str(rule["type"]) for rule in rules if "type" in rule})
            if types:
                requirement = "Expected: " + " or ".join(types) + "."
    return InputIssue(field=field, requirement=requirement[:MAX_INPUT_REQUIREMENT_LENGTH])


def validation_issues(
    schema: Mapping[str, JsonValue], error: ValidationError
) -> tuple[InputIssue, ...]:
    """Bound and deduplicate SDK field failures without exception messages or context."""
    issues: list[InputIssue] = []
    for detail in error.errors(include_input=False, include_context=False, include_url=False):
        issue = declared_input_issue(schema, detail["loc"], detail["type"])
        if issue not in issues:
            issues.append(issue)
        if len(issues) == MAX_INPUT_ISSUES:
            break
    return tuple(issues)


def _properties(schema: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    properties = schema.get("properties", {})
    return properties if isinstance(properties, dict) else {}


def _field_rules(
    schema: Mapping[str, JsonValue], path: tuple[str | int, ...]
) -> tuple[tuple[str, ...], list[Mapping[str, JsonValue]]]:
    nodes: list[Mapping[str, JsonValue]] = [schema]
    names: list[str] = []
    for part in path:
        options = [option for node in nodes for option in _schema_options(schema, node)]
        selected: list[Mapping[str, JsonValue]] = []
        if isinstance(part, int):
            for option in options:
                items = option.get("items")
                if isinstance(items, dict):
                    selected.append(items)
            if selected:
                names.append("[]")
        else:
            for option in options:
                child = _properties(option).get(part)
                if isinstance(child, dict):
                    selected.append(child)
            if selected:
                names.append(part)
            else:
                for option in options:
                    discriminator = option.get("discriminator")
                    if not isinstance(discriminator, dict):
                        continue
                    mapping = discriminator.get("mapping")
                    reference = mapping.get(part) if isinstance(mapping, dict) else None
                    if isinstance(reference, str):
                        selected.append({"$ref": reference})
        if not selected:
            break
        nodes = selected
    return tuple(names), [option for node in nodes for option in _schema_options(schema, node)]


def _schema_options(
    root: Mapping[str, JsonValue],
    node: Mapping[str, JsonValue],
    seen: frozenset[str] = frozenset(),
) -> Iterator[Mapping[str, JsonValue]]:
    yield node
    reference = node.get("$ref")
    if isinstance(reference, str) and reference not in seen:
        if not reference.startswith("#/"):
            raise ValueError("Input schemas must use local references")
        target: JsonValue = dict(root)
        for segment in reference[2:].split("/"):
            if not isinstance(target, dict):
                raise ValueError("Invalid input schema reference")
            target = target[segment.replace("~1", "/").replace("~0", "~")]
        if isinstance(target, dict):
            yield from _schema_options(root, target, seen | {reference})
    for key in ("allOf", "anyOf", "oneOf"):
        members = node.get(key)
        if isinstance(members, list):
            for member in members:
                if isinstance(member, dict):
                    yield from _schema_options(root, member, seen)
