from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx2
import pytest

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.updates import UpdateAdapter
from action1_mcp.exceptions import Action1ObjectNotFound, InvalidUpstreamResponse
from tests.support.action1_client import make_settings
from tests.support.http import mock_api


@asynccontextmanager
async def make_updates_client(
    transport: httpx2.AsyncBaseTransport,
) -> AsyncGenerator[UpdateAdapter]:
    settings = make_settings()
    async with httpx2.AsyncClient(
        base_url=str(settings.url),
        transport=transport,
    ) as http_client:
        yield UpdateAdapter(Action1Transport(settings, http_client))


@pytest.mark.anyio
async def test_list_missing_updates_uses_exact_endpoint_route_and_release_filter() -> None:
    observed_path = ""

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        nonlocal observed_path
        observed_path = request.url.raw_path.decode().split("?", maxsplit=1)[0]
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "old",
                        "name": "Old",
                        "versions": [{"id": "old-v", "release_date": "2026-01-01"}],
                    },
                    {
                        "id": "new",
                        "name": "New",
                        "versions": [{"id": "new-v", "release_date": "2026-08-01"}],
                    },
                ]
            },
        )

    async with make_updates_client(mock_api(handle_request)) as client:
        page = await client.list_missing_updates(
            "org-1",
            endpoint_id="endpoint/1",
            released_since="2026-07-01",
        )
        empty_page = await client.list_missing_updates(
            "org-1",
            endpoint_id="endpoint/1",
            released_since="2027-01-01",
        )

    assert observed_path.endswith("/endpoints/managed/org-1/endpoint%2F1/missing-updates")
    assert [item.package_id for item in page.items] == ["new"]
    assert empty_page.items == []


@pytest.mark.anyio
async def test_listed_update_ids_read_exact_affected_endpoints() -> None:
    observed_paths: list[str] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        observed_paths.append(request.url.raw_path.decode())
        if request.url.path.endswith("/endpoints"):
            return httpx2.Response(
                200,
                json={
                    "items": [{"id": "endpoint-1", "name": "WS-1", "installed_version": "9.0"}],
                    "next_page": "/next",
                },
            )
        if request.url.raw_path.split(b"?", maxsplit=1)[0].endswith(
            b"/software-repository/org%2F1/package%2F1"
        ):
            return httpx2.Response(
                200,
                json={
                    "id": "package/1",
                    "name": "Package",
                    "update_type": "App",
                    "versions": [
                        {"id": "another-version", "version": "9.0"},
                        {
                            "id": "version/1",
                            "version": "10.0",
                            "release_date": "2026-08-01",
                            "minimum_required_agent_version": "5.0",
                            "security_severity": "Important",
                            "update_type": "Security Updates",
                            "security_CVE": ",".join(f"CVE-2026-{1000 + i}" for i in range(1001)),
                        },
                    ],
                },
            )
        if request.url.raw_path.split(b"?", maxsplit=1)[0].endswith(b"/updates/org%2F1"):
            return httpx2.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "package/1",
                            "name": "Update",
                            "versions": [
                                {
                                    "id": "version/1",
                                    "update_type": "Security Updates",
                                    "approval_status": "Approved",
                                    "scoped_approvals": [
                                        {
                                            "type": "Organization",
                                            "status": "Approved",
                                            "organization_id": "org/1",
                                        }
                                    ],
                                }
                            ],
                        }
                    ]
                },
            )
        return httpx2.Response(500)

    async with make_updates_client(mock_api(handle_request)) as client:
        listed = await client.list_missing_updates("org/1", limit=1)
        update = listed.items[0]
        version = (
            await client.get_update_version("org/1", update.package_id, update.version_id)
        ).data
        endpoints = await client.list_affected_endpoints(
            "org/1", update.package_id, update.version_id, limit=1
        )

    assert update.package_id == "package/1"
    assert update.version_id == "version/1"
    assert update.update_type == "Security Updates"
    assert update.approval_status == "Approved"
    assert len(update.scoped_approvals) == 1
    assert update.scoped_approvals[0].organization_id == "org/1"
    assert version.version == "10.0"
    assert version.security_severity == "Important"
    assert 0 < len(version.security_cves) <= 1000
    assert version.security_cves_total == 1001
    assert version.security_cves_partial
    assert version.minimum_agent_version == "5.0"
    assert version.update_type == "Security Updates"
    assert version.approval_status is None
    assert version.scoped_approvals == ()
    assert endpoints.items[0].endpoint_id == "endpoint-1"
    assert endpoints.next_offset is not None
    assert observed_paths == [
        "/api/3.0/updates/org%2F1?from=0&limit=1",
        "/api/3.0/software-repository/org%2F1/package%2F1?fields=versions",
        "/api/3.0/updates/org%2F1/package%2F1/versions/version%2F1/endpoints?from=0&limit=1",
    ]


@pytest.mark.anyio
async def test_update_version_missing_from_repository_package_is_not_found() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, json={"id": "package-1", "name": "Package", "versions": [{"id": "other"}]}
        )

    async with make_updates_client(mock_api(handle_request)) as client:
        with pytest.raises(Action1ObjectNotFound):
            await client.get_update_version("org-1", "package-1", "version-1")


@pytest.mark.anyio
async def test_update_version_rejects_mismatched_repository_package() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, json={"id": "other-package", "name": "Package", "versions": [{"id": "version-1"}]}
        )

    async with make_updates_client(mock_api(handle_request)) as client:
        with pytest.raises(InvalidUpstreamResponse, match="package ID does not match"):
            await client.get_update_version("org-1", "package-1", "version-1")


@pytest.mark.anyio
async def test_update_version_rejects_duplicate_repository_versions() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "id": "package-1",
                "name": "Package",
                "versions": [{"id": "version-1"}, {"id": "version-1"}],
            },
        )

    async with make_updates_client(mock_api(handle_request)) as client:
        with pytest.raises(InvalidUpstreamResponse, match="duplicate version IDs"):
            await client.get_update_version("org-1", "package-1", "version-1")


@pytest.mark.anyio
async def test_empty_release_filtered_page_preserves_raw_continuation() -> None:

    def handle(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "old",
                        "name": "Old",
                        "versions": [{"id": "v", "release_date": "2025-01-01"}],
                    }
                ],
                "total_items": "2",
                "next_page": "/next",
            },
        )

    async with make_updates_client(mock_api(handle)) as client:
        page = await client.list_missing_updates("org-1", released_since="2026-01-01")
    assert page.items == []
    assert page.total_items is None
    assert page.next_offset is not None
    assert page.next_offset == 1


@pytest.mark.anyio
async def test_endpoint_cve_fragments_resume_same_source_and_reject_changed_filtered_row() -> None:
    from action1_mcp.pagination import StaleContinuation

    cves = [f"CVE-2026-{1000 + i}" for i in range(1008)]
    release_date = "2026-08-01"

    def respond(request: httpx2.Request) -> httpx2.Response:
        assert request.url.path.endswith("/endpoints/managed/org-1/endpoint-1/missing-updates")
        offset, limit = int(request.url.params["from"]), int(request.url.params["limit"])
        rows = [
            {
                "id": "large",
                "name": "Large",
                "versions": [
                    {"id": "v1", "release_date": release_date, "security_CVE": ",".join(cves)}
                ],
            },
            {"id": "other", "name": "Other", "versions": [{"id": "v2", "security_CVE": None}]},
        ]
        return httpx2.Response(
            200,
            json={
                "items": rows[offset : offset + limit],
                "total_items": "2",
                "next_page": "/next" if offset + limit < len(rows) else "",
            },
        )

    async with make_updates_client(mock_api(respond)) as reader:
        first = await reader.list_missing_updates(
            "org-1", endpoint_id="endpoint-1", released_since="2026-01-01", limit=1
        )
        position = first.continuation
        assert position is not None and position.offset == 0 and position.cve_offset == 1000
        assert first.items[0].security_cves_total == 1008
        release_date = "2025-01-01"
        with pytest.raises(StaleContinuation):
            await reader.list_missing_updates(
                "org-1",
                endpoint_id="endpoint-1",
                released_since="2026-01-01",
                offset=position.offset,
                cve_offset=position.cve_offset,
                fingerprint=position.fingerprint,
                limit=2,
            )
        release_date = "2026-08-01"
        second = await reader.list_missing_updates(
            "org-1",
            endpoint_id="endpoint-1",
            released_since="2026-01-01",
            offset=position.offset,
            cve_offset=position.cve_offset,
            fingerprint=position.fingerprint,
            limit=2,
        )
    assert [row.package_id for row in second.items] == ["large", "other"]
    assert first.items[0].security_cves + second.items[0].security_cves == tuple(cves)
    assert second.items[0].security_cves_offset == 1000
    assert second.items[1].security_cves_total is None
    assert first.total_items is second.total_items is None
    assert second.continuation is second.next_offset is None


@pytest.mark.anyio
async def test_cve_fragments_respect_byte_budget_without_losing_entries() -> None:
    from action1_mcp.limits import MAX_PAGE_BYTES, json_size
    from action1_mcp.pagination import UpdateContinuation

    cves = tuple(f"CVE-2026-{i:080d}" for i in range(600))

    def respond(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {
                        "id": "large",
                        "name": "Large",
                        "versions": [{"id": "v", "security_CVE": ",".join(cves)}],
                    }
                ],
                "total_items": "1",
            },
        )

    recovered: list[str] = []
    position = UpdateContinuation()
    async with make_updates_client(mock_api(respond)) as reader:
        for _ in range(4):
            page = await reader.list_missing_updates(
                "org-1",
                offset=position.offset,
                cve_offset=position.cve_offset,
                fingerprint=position.fingerprint,
            )
            assert json_size(page.items) <= MAX_PAGE_BYTES
            assert page.items[0].security_cves_offset == len(recovered)
            assert page.total_items == 1
            recovered.extend(page.items[0].security_cves)
            if page.continuation is None:
                break
            position = page.continuation
        else:
            pytest.fail("CVE continuation did not terminate")
    assert tuple(recovered) == cves
