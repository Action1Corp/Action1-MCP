"""Process-fixed resource budgets shared by transport and evidence projections."""

from collections.abc import Iterable, Mapping
from typing import cast

from pydantic_core import to_json

from action1_mcp.exceptions import InvalidUpstreamResponse

MAX_HTTP_BYTES = 4 * 1024 * 1024
MAX_INPUT_TEXT = 1_024
MAX_EVIDENCE_TEXT = 4_096
MAX_EVIDENCE_MEMBERS = 1_000
MAX_CATALOG_BYTES = 128_000
MAX_RESULT_BYTES = 65_536
MAX_SUMMARY_BYTES = 1_024
MAX_PAGE_BYTES = 32_768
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


def validate_structure(
    value: object,
    *,
    text_limit: int,
    member_limit: int,
    depth_limit: int = 16,
    node_limit: int = 20_000,
) -> None:
    """Reject oversized decoded data before constructing typed evidence."""
    remaining = node_limit

    def visit(item: object, depth: int) -> None:
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > depth_limit:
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

    visit(value, 0)


def bounded_prefix[T](
    items: Iterable[T], *, max_bytes: int = MAX_PAGE_BYTES
) -> tuple[list[T], bool]:
    """Retain a complete JSON-array prefix and report any unreturned evidence."""
    retained: list[T] = []
    size = 2
    for item in items:
        next_size = size + json_size(item) + bool(retained)
        if next_size > max_bytes or len(retained) >= MAX_EVIDENCE_MEMBERS:
            if not retained:
                raise InvalidUpstreamResponse("Action1 record exceeds its byte budget")
            return retained, True
        retained.append(item)
        size = next_size
    return retained, False
