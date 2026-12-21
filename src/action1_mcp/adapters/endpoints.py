"""Adapt Action1 endpoint, group, and software evidence for MCP."""

from typing import Protocol
from urllib.parse import unquote

from action1_mcp.action1_api.contracts import PagePrefix
from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import (
    ApiEndpoint,
    ApiEndpointSoftwareQuery,
    ApiEndpointsQuery,
    ApiEndpointsResponse,
    ApiGroupMember,
    ApiGroupMembersQuery,
    ApiGroupMembersResponse,
    ApiGroupsQuery,
    ApiSoftwareEndpoint,
    ApiSoftwareInventoryQuery,
    ApiSoftwareSummary,
)
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.references import validated_action1_reference_path
from action1_mcp.exceptions import (
    Action1ObjectAmbiguous,
    Action1ObjectNotFound,
    InvalidUpstreamResponse,
)
from action1_mcp.limits import (
    DEFAULT_PAGE_LIMIT,
    SOFTWARE_PAGE_DEFAULT,
    SOFTWARE_PAGE_MAX,
    page_budget,
    validate_page_limit,
)
from action1_mcp.mcp_models.endpoints import (
    EndpointGroup,
    EndpointPlatform,
    EndpointStatus,
    EndpointSummary,
    GroupMember,
    HealthStatusFilter,
    InstalledSoftware,
    InstalledSoftwareSummary,
    InstalledSoftwareUpdate,
    OnlineStatus,
    RebootRequired,
)
from action1_mcp.pagination import (
    Page,
    project_page,
)

MAX_NAME_CANDIDATES = 3
MIN_GROUP_SOURCE_LIMIT = 2
MAX_SOFTWARE_UPDATE_REFERENCES = 25


class EndpointReader(Protocol):
    """Endpoint and group reads required by MCP endpoint tools."""

    async def list_endpoints(
        self,
        org_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
        status: EndpointStatus | None = None,
        platform: EndpointPlatform | None = None,
        online_status: OnlineStatus | None = None,
        update_status: HealthStatusFilter | None = None,
        vulnerability_status: HealthStatusFilter | None = None,
        reboot_required: RebootRequired | None = None,
        group_id: str | None = None,
        name_query: str | None = None,
    ) -> Page[EndpointSummary]: ...

    async def get_endpoint(self, org_id: str, endpoint_id: str) -> EndpointSummary: ...

    async def resolve_endpoint_name(self, org_id: str, endpoint_name: str) -> EndpointSummary: ...

    async def list_installed_software(
        self,
        org_id: str,
        endpoint_id: str,
        *,
        offset: int = 0,
        limit: int = SOFTWARE_PAGE_DEFAULT,
        max_bytes: int | None = None,
    ) -> Page[InstalledSoftware]: ...

    async def list_software_inventory(
        self,
        org_id: str,
        *,
        query: str | None = None,
        live_only: bool | None = None,
        offset: int = 0,
        limit: int = SOFTWARE_PAGE_DEFAULT,
    ) -> Page[InstalledSoftwareSummary]: ...

    async def list_groups(
        self,
        org_id: str,
        *,
        query: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[EndpointGroup]: ...

    async def list_group_members(
        self,
        org_id: str,
        group_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[GroupMember]: ...


class EndpointAdapter:
    """Read endpoint inventory through generated Action1 operations."""

    def __init__(self, transport: Action1Transport) -> None:
        self._transport = transport

    async def list_endpoints(
        self,
        org_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
        status: EndpointStatus | None = None,
        platform: EndpointPlatform | None = None,
        online_status: OnlineStatus | None = None,
        update_status: HealthStatusFilter | None = None,
        vulnerability_status: HealthStatusFilter | None = None,
        reboot_required: RebootRequired | None = None,
        group_id: str | None = None,
        name_query: str | None = None,
    ) -> Page[EndpointSummary]:
        """Return one bounded endpoint page from the organization or exact group."""
        prefix = await self._inventory_page(
            org_id,
            group_id,
            offset=offset,
            limit=limit,
            status=status,
            OS=platform,
            online_status=online_status,
            update_status=update_status,
            vulnerability_status=vulnerability_status,
            reboot_required=reboot_required,
            filter=name_query.strip() if name_query is not None else None,
        )
        rows = (_to_endpoint(item, EndpointSummary) for item in prefix.page.items)
        return project_page(
            prefix,
            (
                row if online_status is None or row.online_status == online_status else None
                for row in rows
            ),
            offset=offset,
            limit=limit,
            filtered=online_status is not None,
            max_bytes=page_budget(org_id),
        )

    async def get_endpoint(self, org_id: str, endpoint_id: str) -> EndpointSummary:
        """Read one exact endpoint by stable ID."""
        normalized_id = endpoint_id.strip()
        if not normalized_id:
            raise ValueError("endpoint_id must not be blank")
        payload = await operations.endpoint(
            self._transport, org_id=org_id, endpoint_id=normalized_id
        )
        endpoint = _to_endpoint(payload, EndpointSummary)
        if endpoint.id != normalized_id:
            raise InvalidUpstreamResponse("Action1 endpoint ID does not match the request")
        return endpoint

    async def resolve_endpoint_name(self, org_id: str, endpoint_name: str) -> EndpointSummary:
        """Resolve one case-insensitive exact name without guessing."""
        normalized_name = endpoint_name.strip().casefold()
        if not normalized_name:
            raise ValueError("endpoint_name must not be blank")
        page = await self.list_endpoints(
            org_id,
            limit=MAX_NAME_CANDIDATES,
            name_query=endpoint_name,
        )
        exact_matches = [item for item in page.items if item.name.casefold() == normalized_name]
        if len(exact_matches) > 1 or page.next_offset is not None:
            raise Action1ObjectAmbiguous("endpoint name is ambiguous; provide endpoint_id")
        if not exact_matches:
            raise Action1ObjectNotFound("Action1 endpoint name was not found")
        return exact_matches[0]

    async def list_installed_software(
        self,
        org_id: str,
        endpoint_id: str,
        *,
        offset: int = 0,
        limit: int = SOFTWARE_PAGE_DEFAULT,
        max_bytes: int | None = None,
    ) -> Page[InstalledSoftware]:
        """Read one bounded installed-software page for an exact endpoint."""
        validate_page_limit(limit, maximum=SOFTWARE_PAGE_MAX)
        page = await operations.endpoint_software(
            self._transport,
            org_id=org_id,
            endpoint_id=endpoint_id,
            query=ApiEndpointSoftwareQuery.model_validate({"from": offset, "limit": limit}),
        )
        return project_page(
            page,
            (_to_installed_software(item) for item in page.items),
            max_bytes=max_bytes,
            offset=offset,
            limit=limit,
            allow_lower_bound=True,
        )

    async def list_software_inventory(
        self,
        org_id: str,
        *,
        query: str | None = None,
        live_only: bool | None = None,
        offset: int = 0,
        limit: int = SOFTWARE_PAGE_DEFAULT,
    ) -> Page[InstalledSoftwareSummary]:
        """Read one bounded organization-wide installed-software aggregate page."""
        validate_page_limit(limit, maximum=SOFTWARE_PAGE_MAX)
        normalized_query = query.strip() if query is not None else None
        if normalized_query == "":
            raise ValueError("query must not be blank")
        page = await operations.software_inventory(
            self._transport,
            org_id=org_id,
            query=ApiSoftwareInventoryQuery.model_validate(
                {
                    "from": offset,
                    "limit": limit,
                    **({"filter": normalized_query} if normalized_query is not None else {}),
                    **(
                        {"live_only": "yes" if live_only else "no"} if live_only is not None else {}
                    ),
                }
            ),
        )
        return project_page(
            page,
            (
                _to_software_summary(item, org_id, self._transport.api_base_url)
                if live_only is not True or item.response_type == "live"
                else None
                for item in page.items
            ),
            offset=offset,
            limit=limit,
            filtered=live_only is True,
            allow_lower_bound=True,
            max_bytes=page_budget(org_id),
        )

    async def list_groups(
        self,
        org_id: str,
        *,
        query: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[EndpointGroup]:
        """Read one bounded group page."""
        validate_page_limit(limit)
        page = await operations.groups(
            self._transport,
            org_id=org_id,
            query=ApiGroupsQuery.model_validate(
                {
                    "from": offset,
                    "limit": max(limit, MIN_GROUP_SOURCE_LIMIT),
                    **({"filter": query.strip()} if query is not None else {}),
                }
            ),
        )
        return project_page(
            page,
            (
                EndpointGroup(id=item.id, name=item.name, description=item.description or "")
                for item in page.items
            ),
            offset=offset,
            limit=limit,
            max_bytes=page_budget(org_id),
        )

    async def list_group_members(
        self,
        org_id: str,
        group_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[GroupMember]:
        """Read one bounded endpoint-group member page."""
        prefix = await self._inventory_page(org_id, group_id, offset=offset, limit=limit)
        return project_page(
            prefix,
            (_to_endpoint(item, GroupMember) for item in prefix.page.items),
            offset=offset,
            limit=limit,
            max_bytes=page_budget(org_id),
        )

    async def _inventory_page(
        self,
        org_id: str,
        group_id: str | None,
        *,
        offset: int,
        limit: int,
        **filters: str | None,
    ) -> PagePrefix[ApiEndpointsResponse | ApiGroupMembersResponse]:
        validate_page_limit(limit)
        values = {"from": offset, "limit": limit, **filters}
        if group_id is None:
            return await operations.endpoints(
                self._transport, org_id=org_id, query=ApiEndpointsQuery.model_validate(values)
            )
        group = await operations.group(self._transport, org_id=org_id, group_id=group_id)
        if group.id != group_id:
            raise InvalidUpstreamResponse("Action1 group ID does not match the request")
        return await operations.group_members(
            self._transport,
            org_id=org_id,
            group_id=group_id,
            query=ApiGroupMembersQuery.model_validate(values),
        )


def _to_endpoint[T: EndpointSummary](item: ApiEndpoint | ApiGroupMember, model: type[T]) -> T:
    values: dict[str, object] = item.model_dump(include=set(model.model_fields), exclude_none=True)
    for field in ("agent_install_date", "last_seen", "last_boot_time"):
        if values.get(field) in (0, "0", ""):
            values.pop(field)
    if item.online_status == "UNDEFINED" or (
        item.online_status == "ERROR"
        and "last_seen" in item.model_fields_set
        and "last_seen" not in values
    ):
        values.pop("online_status")
    if item.reboot_required == "":
        values.pop("reboot_required")
    return model.model_validate(values)


def _to_installed_software(item: ApiSoftwareEndpoint) -> InstalledSoftware:
    return InstalledSoftware(
        name=item.fields.name,
        version=item.fields.version,
        vendor=item.fields.vendor,
        install_type=item.fields.install_type,
        install_location=item.fields.install_location,
        installed_for=item.fields.installed_for,
        install_date=item.fields.install_date,
        last_refresh=item.last_refresh,
        response_type=item.response_type or "unknown",
    )


def _to_software_summary(
    item: ApiSoftwareSummary, org_id: str, api_base_url: str
) -> InstalledSoftwareSummary:
    updates = item.fields.missing_updates or ()
    drilldown_identity = _parse_drilldown_identity(
        item.drilldown,
        org_id=org_id,
        api_base_url=api_base_url,
    )
    return InstalledSoftwareSummary(
        row_id=item.id,
        drilldown_report_id=(drilldown_identity[0] if drilldown_identity is not None else None),
        drilldown_row_id=(drilldown_identity[1] if drilldown_identity is not None else None),
        name=item.fields.name,
        version=item.fields.version,
        vendor=item.fields.vendor,
        platform=item.fields.platform
        if item.fields.platform in ("Windows", "Mac", "Linux")
        else None,
        install_type=item.fields.install_type,
        update_status=item.fields.update_status
        if item.fields.update_status in ("Update Available", "Current", "None")
        else None,
        endpoint_count=(
            int(item.fields.endpoint_count) if item.fields.endpoint_count is not None else None
        ),
        missing_updates=tuple(
            InstalledSoftwareUpdate(
                package_id=item.package_id,
                version_id=item.version_id,
                version=item.version,
            )
            for item in updates[:MAX_SOFTWARE_UPDATE_REFERENCES]
        ),
        missing_updates_partial=len(updates) > MAX_SOFTWARE_UPDATE_REFERENCES,
        last_refresh=item.last_refresh,
        response_type=item.response_type or "unknown",
    )


def _parse_drilldown_identity(
    value: str | None,
    *,
    org_id: str,
    api_base_url: str,
) -> tuple[str, str] | None:
    if value is None:
        return None
    path = validated_action1_reference_path(
        value,
        api_base_url=api_base_url,
        category="software drill-down",
    )
    segments = [unquote(segment) for segment in path.split("/") if segment]
    try:
        index = segments.index("reportdata")
    except ValueError:
        raise InvalidUpstreamResponse(
            "Action1 returned an invalid software drill-down reference"
        ) from None
    tail = segments[index + 1 :]
    if len(tail) != 5:
        raise InvalidUpstreamResponse("Action1 returned an invalid software drill-down reference")
    returned_org_id, report_id, data_segment, returned_row_id, operation = tail
    if (
        returned_org_id != org_id
        or not report_id
        or data_segment != "data"
        or not returned_row_id
        or returned_row_id in {".", ".."}
        or operation != "drilldown"
    ):
        raise InvalidUpstreamResponse("Action1 returned an invalid software drill-down reference")
    return report_id, returned_row_id
