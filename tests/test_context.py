from collections.abc import Mapping

import pytest
from pydantic import HttpUrl, SecretStr

from action1_mcp.adapters.context import ContextAdapter
from action1_mcp.config import Settings
from action1_mcp.exceptions import ReadinessValidationFailed
from tests.support.server import OrganizationCatalog


class StubJsonObjectReader:
    """Return caller-provided payloads and retain safe request metadata."""

    def __init__(self, payloads: dict[str, dict[str, object]]) -> None:
        self.payloads = payloads
        self.calls: list[tuple[str, Mapping[str, str | int | float | bool | None] | None]] = []

    async def get_json_object(
        self,
        path: str,
        *,
        query: Mapping[str, str | int | float | bool | None] | None = None,
    ) -> dict[str, object]:
        self.calls.append((path, query))
        return self.payloads[path]


def make_settings(*org_ids: str) -> Settings:
    return Settings(
        url=HttpUrl("https://app.eu.action1.com"),
        client_id="client@example.com",
        client_secret=SecretStr("secret"),
        allowed_org_ids=org_ids,
    )


def make_reader(*org_ids: str) -> StubJsonObjectReader:
    return StubJsonObjectReader(
        {
            "/me": {"id": "user-1", "type": "User", "password": "must-be-ignored"},
            "/organizations": {
                "items": [
                    {"id": org_id, "name": f"Organization {org_id}", "secret": "ignored"}
                    for org_id in org_ids
                ],
                "next_page": "",
            },
        }
    )


@pytest.mark.anyio
async def test_readiness_rejects_inaccessible_organization() -> None:
    reader = make_reader("org-1")
    client = ContextAdapter(reader, make_settings("org-1", "org-2"))

    with pytest.raises(ReadinessValidationFailed, match="not accessible"):
        await client.validate_readiness()


@pytest.mark.anyio
async def test_list_organizations_filters_paginates_and_reuses_cache() -> None:
    reader = make_reader("org-1", "org-2", "org-3")
    client = ContextAdapter(reader, make_settings("org-1", "org-2", "org-3"))

    first_page = await client.list_organizations(query="organization", limit=2)
    assert first_page.next_offset is not None
    second_page = await client.list_organizations(offset=first_page.next_offset, limit=2)

    assert [item.id for item in first_page.items] == ["org-1", "org-2"]
    assert [item.id for item in second_page.items] == ["org-3"]
    assert [call[0] for call in reader.calls].count("/organizations") == 1


@pytest.mark.anyio
async def test_automatic_scope_completes_short_catalog_deduplicates_and_freezes_until_restart() -> (
    None
):
    import anyio

    source = OrganizationCatalog([f"org-{index}" for index in range(98)] + ["org-0", "org-99"])
    configuration = make_settings().model_copy(update={"organization_cache_ttl_seconds": 0.001})
    adapter = ContextAdapter(source, configuration)
    scope = await adapter.validate_readiness()
    assert scope == (*tuple(f"org-{index}" for index in range(98)), "org-99")
    assert configuration.allowed_org_ids == ()
    source.ids.append("new-org")
    await anyio.sleep(0.002)
    listed = await adapter.list_organizations(limit=100)
    assert tuple(row.id for row in listed.items) == scope
    restarted = ContextAdapter(source, configuration)
    assert await restarted.validate_readiness() == (*scope, "new-org")


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("catalog", "message"),
    [
        ({"items": [], "total_items": "0"}, "No accessible"),
        ({"items": [{"id": "org-1", "name": "One"}]}, "no exact total"),
        ({"items": [], "total_items": "2"}, "incomplete"),
        ({"items": [{"id": "org-1", "name": "One"}], "total_items": "1000"}, "page budget"),
    ],
)
async def test_automatic_scope_rejects_empty_or_unproven_catalog(
    catalog: dict[str, object], message: str
) -> None:
    source = make_reader()
    source.payloads["/organizations"] = catalog
    with pytest.raises(ReadinessValidationFailed, match=message):
        await ContextAdapter(source, make_settings()).validate_readiness()


@pytest.mark.anyio
async def test_automatic_scope_rejects_catalog_larger_than_connection_evidence_budget() -> None:
    source = OrganizationCatalog([f"org-{index}" for index in range(1001)])
    with pytest.raises(ReadinessValidationFailed, match="evidence budget"):
        await ContextAdapter(source, make_settings()).validate_readiness()
