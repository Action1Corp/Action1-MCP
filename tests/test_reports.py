import httpx2
import pytest

from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.mcp_models.reports import ReportFilters
from tests.support.http import mock_api
from tests.support.reports import (
    make_reports_client,
)


@pytest.mark.anyio
async def test_report_catalog_is_cached_filtered_and_locally_paginated() -> None:
    catalog_calls = 0
    observed_query: dict[str, str] = {}

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        nonlocal catalog_calls, observed_query
        catalog_calls += 1
        observed_query = dict(request.url.params)
        return httpx2.Response(
            200,
            json={
                "items": [
                    {"id": "cat-1", "type": "ReportCategory", "name": "Inventory"},
                    {
                        "id": "report-1",
                        "type": "Report",
                        "name": "Software inventory",
                        "description": "Installed products",
                        "parent_category": "/API/reports/all/cat-1",
                        "builtin": "yes",
                        "simple": "yes",
                    },
                    {
                        "id": "report-2",
                        "type": "Report",
                        "name": "Hardware inventory",
                        "parent_category": "/API/reports/all/cat-1",
                    },
                ]
            },
        )

    async with make_reports_client(mock_api(handle_request)) as client:
        first = await client.list_reports(query="inventory", category_id="cat-1", limit=1)
        assert first.next_offset is not None
        second = await client.list_reports(
            query="inventory",
            category_id="cat-1",
            offset=first.next_offset,
            limit=1,
        )

    assert observed_query == {"subtree": "Yes"}
    assert catalog_calls == 1
    assert [item.id for item in first.items + second.items] == ["report-1", "report-2"]
    assert first.items[0].category_id == "cat-1"
    assert first.next_offset is not None
    assert second.next_offset is None


@pytest.mark.parametrize(
    ("sent", "live", "errors", "listed", "expected_state", "expected_unresolved"),
    [
        (5, 3, 1, 1, "pending", 1),
        (2, 0, 2, 2, "failed", 0),
        (3, 2, 1, 1, "partial", 0),
        (3, 2, 1, 2, "unknown", None),
        (2, 2, 0, 0, "complete", 0),
        (None, None, None, 0, "unknown", None),
        (1, 1, 1, 1, "unknown", None),
    ],
)
@pytest.mark.anyio
async def test_report_status_uses_only_documented_counters(
    sent: int | None,
    live: int | None,
    errors: int | None,
    listed: int,
    expected_state: str,
    expected_unresolved: int | None,
) -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/errors"):
            return httpx2.Response(
                200,
                json={
                    "items": [
                        {"id": f"error-{index}", "description": "failed"} for index in range(listed)
                    ],
                    "total_items": str(listed),
                },
            )
        return httpx2.Response(
            200,
            json={
                "items": [],
                "total_sent_requests": str(sent) if sent is not None else None,
                "total_live_responses": str(live) if live is not None else None,
                "total_errors": str(errors) if errors is not None else None,
            },
        )

    async with make_reports_client(mock_api(handle_request)) as client:
        snapshot = await client.get_report_status("org-1", "report-1")

    assert snapshot.data.state == expected_state
    assert snapshot.data.unresolved_endpoints == expected_unresolved
    assert snapshot.data.unresolved_state == (
        "unknown"
        if expected_unresolved is None
        else "offline_or_pending"
        if expected_unresolved > 0
        else "none"
    )


@pytest.mark.anyio
async def test_report_status_returns_bounded_sanitized_partial_errors() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/errors"):
            return httpx2.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "error-1",
                            "timestamp": "2026-08-28T08:00:00Z",
                            "endpoint_id": "endpoint-1",
                            "endpoint_name": "WS-1",
                            "description": "Access denied: secret body",
                        }
                    ],
                    "total_items": "2",
                    "next_page": "/next",
                },
            )
        return httpx2.Response(
            200,
            json={
                "items": [],
                "total_sent_requests": "3",
                "total_live_responses": "1",
                "total_errors": "2",
                "last_requery": "2026-08-28_07-00-00",
            },
        )

    async with make_reports_client(mock_api(handle_request)) as client:
        snapshot = await client.get_report_status("org-1", "report-1", limit=1)

    assert snapshot.data.state == "partial"
    assert snapshot.data.errors[0].category == "permission"
    assert "description" not in snapshot.data.errors[0].model_dump()
    assert snapshot.next_offset is not None


@pytest.mark.anyio
async def test_report_inputs_and_malformed_rows_fail_safely() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [{"id": "row-1", "fields": {"": {"nested": "value"}}}],
                "total_items": "1",
            },
        )

    async with make_reports_client(mock_api(handle_request)) as client:
        with pytest.raises(InvalidUpstreamResponse) as exception_info:
            await client.run_report("org-1", "report-1", filters=ReportFilters())

    assert "nested" not in str(exception_info.value)


@pytest.mark.anyio
async def test_report_cells_preserve_json_and_mark_bounded_values_partial() -> None:
    import json

    nested = [{"Name": "Package", "Versions": ["1", "2"]}]
    fields = {"Nested": nested, "Scalar": 3, "Object": {"A": True}}

    def handle(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {"id": "exact", "fields": fields},
                    {"id": "wide", "fields": {"Nested": list(range(30))}},
                    {"id": "deep", "fields": {"Nested": [[[[["deep"]]]]]}},
                    {
                        "id": "keys",
                        "fields": {"Nested": {"x" * 210: 1, "x" * 200 + "different": 2}},
                    },
                ],
                "total_items": "4",
            },
        )

    async with make_reports_client(mock_api(handle)) as client:
        result = await client.run_report("org-1", "r", filters=ReportFilters())
    exact, *bounded = result.data.rows
    assert json.loads(str(exact.fields["Nested"])) == nested
    assert json.loads(str(exact.fields["Object"])) == {"A": True}
    assert exact.fields["Scalar"] == 3 and not exact.fields_partial
    assert [row.fields_partial for row in bounded] == [True, True, True]
    values = [str(row.fields["Nested"]) for row in bounded]
    assert all(len(value) <= 2000 for value in values)
    decoded = [json.loads(value) for value in values]
    assert decoded[0] == list(range(20))
    assert decoded[2] == {"x" * 200: 1}
