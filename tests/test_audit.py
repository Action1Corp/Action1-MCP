from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx2
import pytest

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.audit import AuditAdapter
from action1_mcp.exceptions import InvalidUpstreamResponse
from tests.support.action1_client import make_settings
from tests.support.http import mock_api


@asynccontextmanager
async def make_audit_client(
    transport: httpx2.AsyncBaseTransport,
) -> AsyncGenerator[AuditAdapter]:
    settings = make_settings()
    async with httpx2.AsyncClient(
        base_url=str(settings.url),
        transport=transport,
    ) as http_client:
        yield AuditAdapter(Action1Transport(settings, http_client))


@pytest.mark.anyio
async def test_audit_page_enforces_scope_actor_window_and_safe_fields() -> None:
    observed_query: dict[str, str] = {}

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        nonlocal observed_query
        observed_query = dict(request.url.params)
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "101",
                        "event": "PATCH",
                        "timestamp": "2026-08-15_10-00-00",
                        "org_id": "org-1",
                        "org_name": "Organization 1",
                        "user_id": "user-1",
                        "user_name": "Alice Admin",
                        "object_name": "Automation",
                        "object_url": "/automations/schedules/org-1/automation-1?token=secret",
                        "status_message": "OK",
                        "description": "secret description",
                        "details": {
                            f"detail-{index:02d}": f"Secret value {index}" for index in range(25)
                        },
                    },
                    {
                        "id": "outside-window",
                        "event": "PATCH",
                        "org_id": "org-1",
                        "timestamp": "2026-09-01_10-00-00",
                        "user_name": "Alice Admin",
                    },
                    {
                        "id": "unrequested-event",
                        "event": "GET",
                        "org_id": "org-1",
                        "timestamp": "2026-08-15_10-00-00",
                        "user_name": "Alice Admin",
                    },
                    {
                        "id": "102",
                        "event": "PATCH",
                        "timestamp": "2026-08-15_10-00-00",
                        "org_id": "org-outside",
                        "user_name": "Alice Admin",
                    },
                    {
                        "id": "103",
                        "event": "PATCH",
                        "timestamp": "2026-08-15_10-00-00",
                        "org_id": "org-2",
                        "user_name": "Different Actor",
                    },
                    {
                        "id": "104",
                        "event": "PATCH",
                        "timestamp": "2026-08-15_10-00-00",
                        "org_id": "org-2",
                        "user_name": "Alice Admin",
                        "details": "opaque live Action1 detail text",
                    },
                ],
                "next_page": "/next",
            },
        )

    async with make_audit_client(mock_api(handle_request)) as client:
        page = await client.list_audit_events(
            ("org-1", "org-2"),
            org_id=None,
            actor="alice",
            events=("PATCH", "DELETE"),
            time_from="2026-08-01_00-00-00",
            time_to="2026-08-28_23-59-59",
            limit=3,
        )

    assert observed_query == {
        "timefrom": "2026-08-01_00-00-00",
        "timeto": "2026-08-28_23-59-59",
        "from": "0",
        "limit": "3",
        "event": "PATCH,DELETE",
        "filter": "alice",
    }
    assert [item.event_id for item in page.items] == ["101", "104"]
    event = page.items[0]
    assert event.org_id == "org-1"
    assert event.object_path == "/automations/schedules/org-1/automation-1"
    assert len(event.detail_keys) == 20
    assert event.details_partial
    assert "details" not in event.model_dump()
    assert "description" not in event.model_dump()
    string_details_event = page.items[1]
    assert string_details_event.detail_keys == ()
    assert string_details_event.details_partial
    assert "details" not in string_details_event.model_dump()
    assert page.next_offset is not None


@pytest.mark.anyio
async def test_malformed_audit_object_url_fails_without_source_value_echo() -> None:
    def respond(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "event-1",
                        "event": "PATCH",
                        "timestamp": "2026-08-15_10-00-00",
                        "org_id": "org-1",
                        "object_url": "https://sensitive-upstream-host\uff0fexample.invalid/object",
                    }
                ]
            },
        )

    async with make_audit_client(mock_api(respond)) as client:
        with pytest.raises(InvalidUpstreamResponse) as failure:
            await client.list_audit_events(
                ("org-1",),
                org_id=None,
                actor=None,
                events=(),
                time_from="2026-08-01_00-00-00",
                time_to="2026-08-28_23-59-59",
            )
    assert "sensitive-upstream-host" not in str(failure.value)


@pytest.mark.parametrize(
    ("time_from", "time_to", "message"),
    [
        ("2026-08-02_00-00-00", "2026-08-01_00-00-00", "before"),
        ("2026-01-01_00-00-00", "2026-03-01_00-00-00", "31 days"),
    ],
)
@pytest.mark.anyio
async def test_audit_rejects_invalid_time_windows_before_access(
    time_from: str,
    time_to: str,
    message: str,
) -> None:
    async with make_audit_client(mock_api(lambda _request: httpx2.Response(500))) as client:
        with pytest.raises(ValueError, match=message):
            await client.list_audit_events(
                ("org-1",),
                org_id="org-1",
                actor=None,
                events=(),
                time_from=time_from,
                time_to=time_to,
            )
