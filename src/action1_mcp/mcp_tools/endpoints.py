"""MCP tools for Action1 endpoint, posture, group, and software inventory reads."""

from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import Field, StrictBool

from action1_mcp.adapters.endpoints import EndpointReader
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, SOFTWARE_PAGE_DEFAULT, page_budget
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.endpoints import (
    EndpointDetails,
    EndpointGroup,
    EndpointPlatform,
    EndpointStatus,
    EndpointSummary,
    GroupMember,
    HealthStatusFilter,
    InstalledSoftwareSummary,
    OnlineStatus,
    RebootRequired,
)
from action1_mcp.mcp_models.inputs import NonBlank, OptionalNonBlank
from action1_mcp.mcp_models.parameters import (
    OrganizationId,
    PageCursor,
    PageLimit,
    SearchQuery,
    SoftwareLimit,
)
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_models.selections import EndpointId, EndpointSelection, SoftwarePage
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.scope import ConnectionScope


def register_endpoint_tools(
    server: ToolServer,
    endpoint_reader: EndpointReader,
    settings: ConnectionScope,
) -> None:
    """Register read-only endpoint and group inventory tools."""

    async def list_endpoints(
        ctx: Context[object, object],
        org_id: OrganizationId = None,
        status: Annotated[
            EndpointStatus | None,
            Field(description="Optional Action1 endpoint management-status filter."),
        ] = None,
        platform: Annotated[
            EndpointPlatform | None,
            Field(description="Optional operating-system platform filter."),
        ] = None,
        online_status: Annotated[
            OnlineStatus | None,
            Field(
                description="Exact online status. Skip unknowns. Follow next_cursor on empty pages."
            ),
        ] = None,
        update_status: Annotated[
            HealthStatusFilter | None,
            Field(description="Optional Action1 update-health filter."),
        ] = None,
        vulnerability_status: Annotated[
            HealthStatusFilter | None,
            Field(description="Optional Action1 vulnerability-health filter."),
        ] = None,
        reboot_required: Annotated[
            RebootRequired | None,
            Field(description="Optional Action1 reboot-required filter."),
        ] = None,
        group_id: Annotated[
            OptionalNonBlank,
            Field(description="Optional exact endpoint-group ID."),
        ] = None,
        query: SearchQuery = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[EndpointSummary]]:
        """List nodes for broad inventory, all node information or an endpoint summary.

        For broad inventory, use only action1_get_connection_info if scope is unknown,
        then read one unfiltered page with limit=100. Report scope, totals, posture and
        unavailable update or vulnerability signals even on a complete page.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await endpoint_reader.list_endpoints(
            resolved_org_id,
            offset=cursors.decode(cursor),
            limit=limit,
            status=status,
            platform=platform,
            online_status=online_status,
            update_status=update_status,
            vulnerability_status=vulnerability_status,
            reboot_required=reboot_required,
            group_id=group_id,
            name_query=query,
        )
        return ToolResult.build(
            data=page.items,
            org_ids=(resolved_org_id,),
            warnings=(
                (
                    "Unknown online status excluded. Matching total is unknown. "
                    "Follow next_cursor even across empty pages.",
                )
                if online_status is not None
                else ()
            ),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def get_endpoint(
        ctx: Context[object, object],
        selection: Annotated[
            EndpointSelection, Field(description="Select exactly one endpoint by ID or exact name.")
        ],
        org_id: OrganizationId = None,
        software: Annotated[
            SoftwarePage | None,
            Field(description="Include installed software with independent bounded pagination."),
        ] = None,
    ) -> ToolResult[EndpointDetails]:
        """Get one endpoint by exact ID or an unambiguous exact name.

        Use software.cursor for installed software. Null means this call did not check software.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        if isinstance(selection, EndpointId):
            endpoint = await endpoint_reader.get_endpoint(resolved_org_id, selection.endpoint_id)
        else:
            endpoint = await endpoint_reader.resolve_endpoint_name(
                resolved_org_id, selection.endpoint_name
            )
        page = (
            await endpoint_reader.list_installed_software(
                resolved_org_id,
                endpoint.id,
                max_bytes=page_budget(resolved_org_id, endpoint),
                offset=cursors.decode(software.cursor),
                limit=software.limit,
            )
            if software is not None
            else None
        )
        return ToolResult.build(
            data=EndpointDetails(
                endpoint=endpoint,
                freshness=endpoint.freshness,
                installed_software=page.items if page is not None else None,
            ),
            org_ids=(resolved_org_id,),
            next_cursor=cursors.encode(page.next_offset) if page is not None else None,
            continuation_warning=(
                "Installed software is partial. Pass next_cursor as software.cursor."
            ),
            total_items=page.total_items if page is not None else None,
        )

    async def list_installed_software(
        ctx: Context[object, object],
        org_id: OrganizationId = None,
        query: SearchQuery = None,
        live_only: Annotated[
            StrictBool | None,
            Field(description="Optional filter: true for live rows, false to include cache rows."),
        ] = None,
        cursor: PageCursor = None,
        limit: SoftwareLimit = SOFTWARE_PAGE_DEFAULT,
    ) -> ToolResult[list[InstalledSoftwareSummary]]:
        """List organization-wide installed-software product/version evidence.

        Find products without enumerating endpoints. Rows include endpoint counts and drill-down
        IDs; there is no group filter.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await endpoint_reader.list_software_inventory(
            resolved_org_id,
            query=query,
            live_only=live_only,
            offset=cursors.decode(cursor),
            limit=limit,
        )
        nested_partial = live_only is True or any(
            item.missing_updates_partial for item in page.items
        )
        warnings: list[str] = []
        if live_only is True:
            warnings.append(
                "live-only evidence retains confirmed live rows; filtered totals are unknown"
            )
        if any(item.missing_updates_partial for item in page.items):
            warnings.append("one or more missing-update reference collections were capped")
        warnings.append("exact endpoint IDs require bounded report row drill-down")
        return ToolResult.build(
            data=page.items,
            org_ids=(resolved_org_id,),
            partial=nested_partial,
            warnings=tuple(warnings),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def list_endpoint_groups(
        ctx: Context[object, object],
        org_id: OrganizationId = None,
        query: SearchQuery = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[EndpointGroup]]:
        """List endpoint groups in one organization, optionally narrowed by text.

        For group patch readiness, pass these IDs directly to action1_get_patch_readiness.
        It checks membership and update impact together.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await endpoint_reader.list_groups(
            resolved_org_id,
            query=query,
            offset=cursors.decode(cursor),
            limit=limit,
        )
        return ToolResult.build(
            data=page.items,
            org_ids=(resolved_org_id,),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def list_group_members(
        ctx: Context[object, object],
        group_id: Annotated[
            NonBlank,
            Field(min_length=1, description="Exact endpoint-group ID."),
        ],
        org_id: OrganizationId = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[GroupMember]]:
        """List endpoints belonging to one exact endpoint-group ID.

        Establish group targets for investigation or patch readiness.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await endpoint_reader.list_group_members(
            resolved_org_id,
            group_id,
            offset=cursors.decode(cursor),
            limit=limit,
        )
        return ToolResult.build(
            data=page.items,
            org_ids=(resolved_org_id,),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    server.register(
        name="action1_list_endpoints",
        title="List endpoints",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(list_endpoints)
    server.register(
        name="action1_get_endpoint",
        title="Get endpoint details",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(get_endpoint)
    server.register(
        name="action1_list_installed_software",
        title="List installed software",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(list_installed_software)
    server.register(
        name="action1_list_endpoint_groups",
        title="List endpoint groups",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(list_endpoint_groups)
    server.register(
        name="action1_list_group_members",
        title="List endpoint group members",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(list_group_members)
