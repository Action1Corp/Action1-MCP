"""Process-fixed resource budgets shared by transport and evidence projections."""

from collections.abc import Mapping
from contextvars import ContextVar
from typing import cast

from pydantic_core import to_json

MAX_HTTP_BYTES = 4 * 1024 * 1024
MAX_INPUT_TEXT = 1_024
MAX_EVIDENCE_TEXT = 4_096
MAX_EVIDENCE_MEMBERS = 1_000
MAX_CATALOG_BYTES = 128_000
MAX_RESULT_BYTES = 65_536
MAX_SUMMARY_BYTES = 1_024
MAX_PAGE_BYTES = 32_768
TEXT_EVIDENCE = ContextVar("text_evidence", default=False)
MAX_DEFINITION_COLLECTION_BYTES = 12_288
MAX_SOURCE_TEXT = 65_536
MAX_SOURCE_MEMBERS = 2_000
DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 100
DEFAULT_REPORT_ERROR_LIMIT = 20
SOFTWARE_PAGE_DEFAULT = 20
SOFTWARE_PAGE_MAX = 50


def validate_page_limit(limit: int, *, maximum: int = MAX_PAGE_LIMIT) -> None:
    """Reject page sizes outside the selected resource policy."""
    if not 1 <= limit <= maximum:
        raise ValueError(f"limit must be between 1 and {maximum}")


def json_size(value: object) -> int:
    """Measure compact UTF-8 JSON without ASCII expansion or a text mirror."""
    return len(to_json(value, by_alias=True))


def page_budget(*fixed: object) -> int:
    """Reserve metadata and charge evidence that shares the response with a page."""
    copies = 2 if TEXT_EVIDENCE.get() else 1
    available = (MAX_RESULT_BYTES - 4_096) // copies
    return min(MAX_PAGE_BYTES, available - sum(page_item_size(value) for value in fixed))


def page_item_size(value: object) -> int:
    """Charge the average size of the structured and JSON-escaped text copies."""
    if not TEXT_EVIDENCE.get():
        return json_size(value)
    raw = to_json(value, by_alias=True)
    escaped = len(to_json(raw.decode())) - 2
    return (len(raw) + escaped + 1) // 2


class NodeLimitExceeded(ValueError):
    """The next JSON node would exceed the aggregate budget."""


def validate_structure(
    value: object,
    *,
    text_limit: int,
    member_limit: int,
    depth_limit: int = 16,
    node_limit: int = 20_000,
    depth: int = 0,
) -> int:
    """Validate decoded evidence and return the remaining node budget."""
    remaining = node_limit

    def visit(item: object, depth: int) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0:
            raise NodeLimitExceeded
        if depth > depth_limit:
            raise ValueError("evidence exceeds its structure budget")
        if isinstance(item, str):
            if len(item) > text_limit:
                raise ValueError("text exceeds its resource budget")
        elif isinstance(item, Mapping):
            members = cast(Mapping[object, object], item)
            if len(members) > member_limit:
                raise ValueError("collection exceeds its resource budget")
            for key, child in members.items():
                visit(key, depth + 1)
                visit(child, depth + 1)
        elif isinstance(item, list | tuple):
            children = cast(list[object] | tuple[object, ...], item)
            if len(children) > member_limit:
                raise ValueError("collection exceeds its resource budget")
            for child in children:
                visit(child, depth + 1)

    visit(value, depth)
    return remaining
