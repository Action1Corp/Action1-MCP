"""Adapt Action1 identity, organization, and cross-object search reads."""

from typing import Protocol

import anyio

from action1_mcp.action1_api.contracts import JsonObjectReader
from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import ApiOrganizationsQuery, ApiSearchQuery
from action1_mcp.cache import SnapshotCache
from action1_mcp.config import Settings, validate_allowed_org_ids
from action1_mcp.exceptions import (
    InvalidUpstreamResponse,
    ReadinessValidationFailed,
    UpstreamUnavailable,
)
from action1_mcp.limits import (
    DEFAULT_PAGE_LIMIT,
    MAX_EVIDENCE_MEMBERS,
    MAX_PAGE_BYTES,
    MAX_PAGE_LIMIT,
    json_size,
    validate_page_limit,
)
from action1_mcp.mcp_models.context import OrganizationSummary, SearchResult
from action1_mcp.pagination import Page, bounded_page, page_has_next, parse_page_total

MAX_ORGANIZATION_PAGES = 20
MAX_SEARCH_RESULTS = 10


class ContextReader(Protocol):
    """Identity and organization reads needed by MCP context tools and readiness."""

    async def validate_readiness(self) -> tuple[str, ...]: ...

    async def list_organizations(
        self,
        *,
        query: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[OrganizationSummary]: ...

    async def search(
        self,
        org_id: str,
        query: str,
    ) -> list[SearchResult]: ...


class ContextAdapter:
    """Validate and read the fixed Action1 identity and organization scope."""

    def __init__(self, transport: JsonObjectReader, settings: Settings) -> None:
        self._transport = transport
        self._settings = settings
        self._allowed_org_ids = settings.allowed_org_ids or None
        self._organization_cache = SnapshotCache(
            self._load_allowed_organizations, settings.organization_cache_ttl_seconds
        )

    async def validate_readiness(self) -> tuple[str, ...]:
        """Validate the configured Action1 identity and organization scope."""
        user = await operations.current_user(self._transport)
        if not user.id.strip():
            raise ReadinessValidationFailed("Action1 /me returned an empty user ID")
        organizations = await self._allowed_organizations()
        accessible_ids = tuple(organization.id for organization in organizations)
        if self._allowed_org_ids is None:
            if not accessible_ids:
                raise ReadinessValidationFailed("No accessible Action1 organizations were found")
            self._allowed_org_ids = accessible_ids
        elif set(self._allowed_org_ids) - set(accessible_ids):
            raise ReadinessValidationFailed(
                "One or more configured Action1 organizations are not accessible"
            )
        return self._allowed_org_ids

    async def list_organizations(
        self,
        *,
        query: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[OrganizationSummary]:
        validate_page_limit(limit)
        organizations = await self._allowed_organizations()
        normalized_query = query.strip().casefold() if query is not None else ""
        filtered = [
            organization
            for organization in organizations
            if not normalized_query or normalized_query in organization.name.casefold()
        ]
        return bounded_page(
            filtered[offset : offset + limit],
            offset=offset,
            limit=limit,
            has_next=offset + limit < len(filtered),
        )

    async def search(
        self,
        org_id: str,
        query: str,
    ) -> list[SearchResult]:
        if not query.strip():
            raise ValueError("query must not be blank")
        result_page = await operations.search(
            self._transport,
            org_id=org_id,
            query=ApiSearchQuery.model_validate(
                {"query": query.strip(), "limit": MAX_SEARCH_RESULTS}
            ),
        )
        results: list[SearchResult] = []
        for item in result_page.items[:MAX_SEARCH_RESULTS]:
            if item.type is None:
                raise InvalidUpstreamResponse("Action1 search result has no type")
            results.append(SearchResult(id=item.id, type=item.type, name=item.name, org_id=org_id))
        return results

    async def _allowed_organizations(self) -> tuple[OrganizationSummary, ...]:
        return await self._organization_cache.get()

    async def _load_allowed_organizations(self) -> tuple[OrganizationSummary, ...]:
        organizations: dict[str, OrganizationSummary] = {}
        offset = 0
        expected_total: int | None = None
        deadline = anyio.current_time() + self._settings.request_timeout_seconds
        for _page_number in range(MAX_ORGANIZATION_PAGES):
            if anyio.current_time() >= deadline:
                raise UpstreamUnavailable("Action1 organization discovery exceeded its time budget")
            page = await operations.organizations(
                self._transport,
                query=ApiOrganizationsQuery.model_validate(
                    {"from": offset, "limit": MAX_PAGE_LIMIT}
                ),
            )
            total = parse_page_total(
                page.total_items, current_offset=offset, returned_item_count=len(page.items)
            )
            if self._allowed_org_ids is None and total is None:
                raise ReadinessValidationFailed("Action1 organization catalog has no exact total")
            if expected_total is not None and total != expected_total:
                raise ReadinessValidationFailed(
                    "Action1 organization catalog changed during discovery"
                )
            expected_total = total
            for item in page.items:
                organization_id = validate_allowed_org_ids((item.id,))[0]
                if self._allowed_org_ids is None or organization_id in self._allowed_org_ids:
                    organizations.setdefault(
                        organization_id,
                        OrganizationSummary(
                            id=organization_id, name=item.name, description=item.description or ""
                        ),
                    )
            if (
                len(organizations) > MAX_EVIDENCE_MEMBERS
                or json_size(tuple(organizations)) > MAX_PAGE_BYTES
            ):
                raise ReadinessValidationFailed(
                    "Action1 organization scope exceeds its evidence budget"
                )
            offset += len(page.items)
            has_next = page_has_next(page)
            if total is not None and offset == total:
                if has_next:
                    raise ReadinessValidationFailed(
                        "Action1 organization continuation exceeds its total"
                    )
                return tuple(organizations.values())
            if total is None and not has_next:
                return tuple(organizations.values())
            if not page.items:
                raise ReadinessValidationFailed("Action1 organization catalog is incomplete")
        raise ReadinessValidationFailed("Action1 organization listing exceeded its page budget")
