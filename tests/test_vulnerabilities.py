from typing import cast

import httpx2
import pytest
from mcp import Client
from mcp.server import MCPServer
from pydantic import JsonValue

from action1_mcp.adapters.vulnerabilities import VulnerabilityReader
from action1_mcp.exceptions import (
    Action1ObjectNotFound,
    InvalidUpstreamResponse,
)
from tests.support.action1_client import make_settings
from tests.support.http import mock_api
from tests.support.server import (
    create_test_server,
)
from tests.support.vulnerabilities import make_vulnerability_client

REMEDIATION_CASES: list[tuple[list[dict[str, object]] | None, bool | None]] = [
    ([{"product_name": "A", "available_updates": []}], False),
    (None, None),
]


@pytest.mark.parametrize(("software", "expected"), REMEDIATION_CASES)
@pytest.mark.anyio
async def test_vulnerability_remediation_unknown_is_not_unpatchable(
    software: list[dict[str, object]] | None,
    expected: bool | None,
) -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [{"cve_id": "CVE-2026-1234", "software": software}],
                "total_items": "1",
            },
        )

    async with make_vulnerability_client(mock_api(handle_request)) as client:
        page = await client.list_vulnerabilities("org-1")

    assert page.items[0].remediable is expected


@pytest.mark.anyio
async def test_vulnerability_detail_and_endpoints_preserve_ids_and_caps() -> None:
    observed_paths: list[str] = []

    def handle_request(request: httpx2.Request) -> httpx2.Response:
        observed_paths.append(request.url.raw_path.decode())
        if request.url.path.endswith("/endpoints"):
            return httpx2.Response(
                200,
                json={
                    "items": [
                        {
                            "endpoint_id": "endpoint-1",
                            "endpoint_name": "WS-1",
                            "OS": "Windows 11",
                            "software": [
                                {"product_name": f"Product {index}"} for index in range(30)
                            ],
                        }
                    ],
                    "total_items": "2",
                },
            )
        return httpx2.Response(
            200,
            json={
                "cve_id": "CVE-2026-1234",
                "base_severity": "Critical",
                "cvss_score": "9.9",
                "description": "x" * 4_010,
                "attack_vector": "Network",
                "cisa_kev": "Yes",
            },
        )

    async with make_vulnerability_client(mock_api(handle_request)) as client:
        detail = await client.get_vulnerability_detail("org/1", "cve-2026-1234")
        endpoints = await client.list_affected_endpoints("org/1", "CVE-2026-1234", limit=1)

    assert detail.cve_id == "CVE-2026-1234"
    assert detail.description is not None and len(detail.description) == 4_000
    assert detail.description_truncated
    assert endpoints.items[0].endpoint_id == "endpoint-1"
    assert len(endpoints.items[0].product_names) == 25
    assert endpoints.items[0].product_evidence_partial
    assert endpoints.next_offset is not None
    assert observed_paths == [
        "/api/3.0/vulnerabilities/org%2F1/CVE-2026-1234",
        "/api/3.0/vulnerabilities/org%2F1/CVE-2026-1234/endpoints?from=0&limit=1",
    ]


@pytest.mark.anyio
async def test_vulnerability_summary_rejects_absent_cve() -> None:
    def handle_request(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"items": [], "total_items": "0"})

    async with make_vulnerability_client(mock_api(handle_request)) as client:
        with pytest.raises(Action1ObjectNotFound):
            await client.get_vulnerability_summary("org-1", "CVE-2026-1234")


@pytest.mark.anyio
async def test_display_status_labels_normalize_to_public_categories() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {"cve_id": f"CVE-2026-{1234 + i}", "remediation_status": label}
                    for i, label in enumerate(["Due soon", "Due later", "Control applied", "N/A"])
                ],
                "total_items": "4",
            },
        )

    async with make_vulnerability_client(mock_api(respond)) as client:
        page = await client.list_vulnerabilities("org-1")
    assert [row.remediation_status for row in page.items] == [
        "Due_soon",
        "Not_required_yet",
        "Compensated",
        None,
    ]


@pytest.mark.anyio
async def test_detail_normalizes_only_source_confirmed_unknown_evidence() -> None:
    fields = {
        "cvss_score": "N/A",
        "published_date": "N/A",
        "cisa_known_ransomware_campaign_use": "Unknown",
        "base_severity": "None",
        "user_interaction": "None",
    }

    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"cve_id": "CVE-2026-1234", **fields})

    async with make_vulnerability_client(mock_api(respond)) as client:
        detail = await client.get_vulnerability_detail("org-1", "CVE-2026-1234")
        fields["user_interaction"] = "unsupported-interaction"
        with pytest.raises(InvalidUpstreamResponse):
            await client.get_vulnerability_detail("org-1", "CVE-2026-1234")
    assert detail.score is None
    assert detail.published_date is None
    assert detail.known_ransomware_use is None
    assert detail.severity == fields.get("base_severity")


ROWS: list[dict[str, object]] = [
    {
        "cve_id": "CVE-2026-1234",
        "software": [
            {
                "product_name": "Browser",
                "available_updates": [{"package_id": "package-1", "version_id": "version-1"}],
            }
        ],
    },
    {"cve_id": "CVE-2026-1235", "software": [{"product_name": "Browser", "available_updates": []}]},
    {"cve_id": "CVE-2026-1236"},
]


def make_server(reader: VulnerabilityReader) -> MCPServer[object]:
    settings = make_settings().model_copy(update={"allowed_org_ids": ("org-1",)})
    return create_test_server(settings, vulnerability_reader=reader)


@pytest.mark.anyio
async def test_kev_search_continues_past_unrelated_candidates() -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        query = request.url.params
        assert query["filter"] == "Yes"
        rows = [
            {"cve_id": "CVE-2026-1000", "cisa_kev": "No"},
            {"cve_id": "CVE-2026-1001"},
            {"cve_id": "CVE-2026-1002", "cisa_kev": "Yes"},
        ]
        offset = int(query["from"])
        return httpx2.Response(200, json={"items": rows[offset : offset + 2], "total_items": "3"})

    tool = "action1_list_vulnerabilities"
    args: dict[str, JsonValue] = {"org_id": "org-1", "cisa_kev": "Yes", "limit": 2}
    async with make_vulnerability_client(mock_api(respond)) as reader:
        async with Client(make_server(reader)) as client:
            first = (await client.call_tool(tool, args)).structured_content
            assert first and first["data"] == [] and first["total_items"] is None
            assert first["completeness"] == "partial" and first["next_cursor"]
            last = (
                await client.call_tool(tool, {**args, "cursor": first["next_cursor"]})
            ).structured_content
            assert last and last["next_cursor"] is None
            assert [row["cve_id"] for row in last["data"]] == ["CVE-2026-1002"]


@pytest.mark.anyio
async def test_filtered_total_is_unknown_and_explained_over_mcp() -> None:
    rows = ROWS

    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"items": rows, "total_items": str(len(rows))})

    async with make_vulnerability_client(mock_api(respond)) as reader:
        async with Client(make_server(reader)) as client:
            result = await client.call_tool(
                "action1_list_vulnerabilities", {"org_id": "org-1", "remediable": True}
            )
    assert not result.is_error
    content = cast(dict[str, object], result.structured_content)
    assert len(cast(list[object], content["data"])) == 1
    assert content["total_items"] is None
    assert content["next_cursor"] is None and content["completeness"] == "complete"
    warnings = cast(list[str], content["warnings"])
    assert any("filter" in warning and "total" in warning for warning in warnings)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "software",
    [
        {"product_name": "Browser", "endpoints_count": "1"},
        {
            "product_name": "Linux package",
            "platform": "Linux",
            "versions": [{"version": "1.0", "install_type": ["DEB"]}],
        },
        {
            "product_name": "Windows package",
            "platform": "Windows",
            "versions": [{"version": "2.0", "install_type": ["MSIX"]}],
        },
    ],
    ids=["numeric-string-count", "linux-install-types", "windows-install-types"],
)
async def test_observed_vulnerability_wire_variants_preserve_product_evidence(
    software: dict[str, object],
) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/CVE-2026-1234"):
            return httpx2.Response(200, json={"cve_id": "CVE-2026-1234", "cvss_score": "9.8"})
        if request.url.path.endswith("/endpoints"):
            return httpx2.Response(
                200,
                json={
                    "items": [
                        {"endpoint_id": "e", "endpoint_name": "Host", "software": [software]}
                    ],
                    "total_items": "1",
                },
            )
        return httpx2.Response(
            200,
            json={
                "items": [{"cve_id": "CVE-2026-1234", "software": [software]}],
                "total_items": "1",
            },
        )

    async with make_vulnerability_client(mock_api(respond)) as reader:
        page = await reader.list_vulnerabilities("org-1")
        async with Client(make_server(reader)) as client:
            impact = await client.call_tool(
                "action1_get_vulnerability_impact", {"cve_id": "CVE-2026-1234"}
            )
            fleet = await client.call_tool("action1_get_fleet_brief", {"org_ids": ["org-1"]})
    product = page.items[0].affected_products[0]
    assert product.product_name == software["product_name"]
    if "endpoints_count" in software:
        assert product.endpoint_count == 1
    else:
        assert product.platform == software["platform"]
        assert product.vulnerable_versions == ("1.0" if software["platform"] == "Linux" else "2.0",)
    assert page.total_items == 1 and page.next_offset is None
    assert product.remediation_availability is None
    assert page.items[0].remediable is None
    assert not impact.is_error and not fleet.is_error
    impact_data = cast(dict[str, JsonValue], impact.structured_content)["data"]
    assert isinstance(impact_data, dict)
    summary = impact_data["vulnerability"]
    assert isinstance(summary, dict)
    assert summary["affected_products"] == [product.model_dump(mode="json")]
    fleet_data = cast(dict[str, JsonValue], fleet.structured_content)["data"]
    assert isinstance(fleet_data, dict)
    organizations = fleet_data["organizations"]
    assert isinstance(organizations, list) and len(organizations) == 1
    assert isinstance(organizations[0], dict)
    risks = organizations[0]["vulnerabilities"]
    assert isinstance(risks, dict)
    assert risks["total"] == risks["unknown"] == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    "fields",
    [
        {"endpoints_count": "1.5"},
        {"endpoints_count": -1},
        {"endpoints_count": 1.5},
        {"versions": [{"version": "1", "install_type": [42]}]},
        {"versions": [{"version": "1", "install_type": "unsupported"}]},
    ],
)
async def test_malformed_product_wire_evidence_still_fails(fields: dict[str, object]) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200,
            json={
                "items": [
                    {"cve_id": "CVE-2026-1234", "software": [{"product_name": "App", **fields}]}
                ],
                "total_items": "1",
            },
        )

    async with make_vulnerability_client(mock_api(respond)) as reader:
        with pytest.raises(InvalidUpstreamResponse):
            await reader.list_vulnerabilities("org-1")
