import pytest

from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.pagination import (
    Page,
    parse_page_total,
)


def test_page_total_preserves_valid_counts_and_unknowns() -> None:
    assert parse_page_total("12", current_offset=5, returned_item_count=2) == 12
    assert parse_page_total(None, current_offset=0, returned_item_count=0) is None
    assert (
        parse_page_total("5+", current_offset=0, returned_item_count=1, allow_lower_bound=True)
        is None
    )


def test_page_total_rejects_lower_bound_without_explicit_route_support() -> None:
    with pytest.raises(InvalidUpstreamResponse):
        parse_page_total("5+", current_offset=0, returned_item_count=1)


def test_cursor_rejects_changed_call_and_tampering() -> None:
    scope = CursorCodec.for_call(
        "action1_list_endpoints", {"org_id": "org-1", "status": "Connected"}
    )
    cursor = scope.encode(50)
    assert cursor is not None
    assert scope.decode(cursor) == 50
    other = CursorCodec.for_call(
        "action1_list_endpoints", {"org_id": "org-2", "status": "Connected"}
    )
    with pytest.raises(ValueError, match="does not match"):
        other.decode(cursor)
    with pytest.raises(ValueError, match="does not match"):
        scope.decode(cursor[:-1] + ("A" if cursor[-1] != "A" else "B"))


def test_cursor_allows_nested_page_size_changes_and_independent_calls() -> None:
    first = CursorCodec.for_call("report", {"selection": {"view": "status", "limit": 10}})
    second = CursorCodec.for_call("report", {"selection": {"view": "status", "limit": 50}})
    cursor = first.encode(10)
    assert second.decode(cursor) == 10
    unrelated = CursorCodec.for_call("other", {})
    assert unrelated.decode(None) == 0
    assert unrelated.encode(None) is None
    assert first.decode(cursor) == 10


def test_generated_page_projection_preserves_raw_continuation_for_filtered_rows() -> None:
    from action1_mcp.action1_api.generated.models import ApiEndpoint, ApiEndpointsResponse
    from action1_mcp.pagination import project_page

    source = ApiEndpointsResponse(
        items=[ApiEndpoint(id="e", name="Endpoint")], total_items="2", next_page=""
    )
    page: Page[str] = project_page(source, [None], offset=0, limit=1, filtered=True)
    assert page.total_items is None
    assert page.next_offset == 1


@pytest.mark.parametrize(
    ("total", "link", "count"),
    [("0", "", 1), ("1", "", 0), (None, "/next", 0), ("1", "/next", 1), ("1", None, 1)],
)
def test_generated_page_projection_rejects_impossible_continuations(
    total: str | None, link: str | None, count: int
) -> None:
    from action1_mcp.action1_api.generated.models import ApiEndpoint, ApiEndpointsResponse
    from action1_mcp.pagination import project_page

    source = ApiEndpointsResponse(
        items=[ApiEndpoint(id="e", name="Endpoint")] * count,
        total_items=total,
        next_page=link,
    )
    with pytest.raises(InvalidUpstreamResponse):
        project_page(source, source.items, offset=0, limit=1)


def test_evidence_references_retain_only_paths_from_the_configured_origin() -> None:
    from action1_mcp.adapters.references import validated_action1_reference_path

    origin = "https://app.eu.action1.com/api/3.0"
    path = "/api/3.0/example/org-1/row-1"
    assert validated_action1_reference_path(path, api_base_url=origin, category="evidence") == path
    assert (
        validated_action1_reference_path(
            "https://app.eu.action1.com" + path, api_base_url=origin, category="evidence"
        )
        == path
    )
    with pytest.raises(InvalidUpstreamResponse):
        validated_action1_reference_path(
            "https://outside.invalid" + path, api_base_url=origin, category="evidence"
        )


def test_update_cursor_preserves_fragment_position_and_rejects_other_kinds() -> None:
    from action1_mcp.pagination import UpdateContinuation

    arguments = {"selection": {"scope": "endpoint", "endpoint_id": "endpoint-1"}}
    codec = CursorCodec.for_call("action1_list_missing_updates", arguments)
    position = UpdateContinuation(offset=2, cve_offset=1000, fingerprint="a" * 64)
    cursor = codec.encode_position(position)
    assert codec.decode_updates(cursor) == position
    resized = CursorCodec.for_call("action1_list_missing_updates", arguments | {"limit": 1})
    assert resized.decode_updates(cursor) == position
    with pytest.raises(ValueError):
        codec.decode(cursor)
    scalar = codec.encode(2)
    assert scalar is not None
    with pytest.raises(ValueError):
        codec.validate(scalar, tool_name="action1_list_missing_updates")
