"""MCP tools for missing-update and update-impact evidence."""

from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import AfterValidator, Field

from action1_mcp.adapters.updates import (
    UpdateReader,
    parse_date_filter,
)
from action1_mcp.limits import DEFAULT_PAGE_LIMIT
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.inputs import NonBlank, OptionalNonBlank
from action1_mcp.mcp_models.parameters import OrganizationId, PageCursor, PageLimit
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_models.selections import EndpointUpdates, OrganizationUpdates, UpdateSelection
from action1_mcp.mcp_models.updates import (
    ApprovalStatusFilter,
    MissingUpdate,
    SecuritySeverity,
    UpdateAffectedEndpoint,
    UpdateImpact,
)
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.pagination import ImpactContinuation, Page
from action1_mcp.scope import ConnectionScope

FRESHNESS_WARNING = "Action1 does not expose source freshness for update inventory"
CVE_FRAGMENT_WARNING = (
    "security_cves is a fragment at security_cves_offset of security_cves_total entries "
    "(null total means unknown). Continue this same tool with next_cursor to retrieve remaining "
    "fragments; merge by package_id/version_id and offset. A null cursor ends this traversal."
)


def _release_date(value: str | None) -> str | None:
    parse_date_filter(value)
    return value


def register_update_tools(
    server: ToolServer,
    update_reader: UpdateReader,
    settings: ConnectionScope,
) -> None:
    """Register read-only missing-update tools."""

    async def list_missing_updates(
        ctx: Context[object, object],
        selection: Annotated[
            UpdateSelection,
            Field(description="Choose organization filters or an exact endpoint route."),
        ],
        org_id: OrganizationId = None,
        severity: Annotated[
            SecuritySeverity | None,
            Field(description="Exact security severity category; higher categories are excluded."),
        ] = None,
        approval_status: Annotated[
            ApprovalStatusFilter | None,
            Field(description="Optional Action1 effective-approval status filter."),
        ] = None,
        released_since: Annotated[
            OptionalNonBlank,
            AfterValidator(_release_date),
            Field(
                json_schema_extra={"format": "date"},
                description="Optional ISO date lower bound; rows with unknown dates are retained.",
            ),
        ] = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[MissingUpdate]]:
        """List missing-update evidence for an organization or one exact endpoint.

        Find candidates for update impact or patch readiness. SLA and latest-version filters
        apply only to organization reads. Release dates and freshness may be unknown.
        A row may recur with a later CVE fragment; follow next_cursor on this same tool to finish
        its CVEs, merging package/version IDs by security_cves_offset. Counts are unique updates.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        position = cursors.decode_updates(cursor)
        page = await update_reader.list_missing_updates(
            resolved_org_id,
            endpoint_id=selection.endpoint_id if isinstance(selection, EndpointUpdates) else None,
            severity=severity,
            approval_status=approval_status,
            released_since=released_since,
            sla_start_day=(
                selection.sla_start_day if isinstance(selection, OrganizationUpdates) else None
            ),
            sla_end_day=(
                selection.sla_end_day if isinstance(selection, OrganizationUpdates) else None
            ),
            only_latest=(
                selection.only_latest if isinstance(selection, OrganizationUpdates) else None
            ),
            offset=position.offset,
            limit=limit,
            cve_offset=position.cve_offset,
            fingerprint=position.fingerprint,
        )
        warnings = [FRESHNESS_WARNING]
        if any(item.security_cves_partial for item in page.items):
            warnings.append(CVE_FRAGMENT_WARNING)
            warnings.append("total_items counts unique updates, not repeated CVE fragments")
        if released_since is not None:
            warnings.append("updates with an unknown release date are retained")
            warnings.append(
                "release-filtered total is unknown; upstream total includes older updates"
            )
        return ToolResult.build(
            data=page.items,
            partial=any(item.security_cves_partial for item in page.items),
            org_ids=(resolved_org_id,),
            warnings=tuple(warnings),
            next_cursor=cursors.encode_position(page.continuation),
            total_items=None if released_since is not None else page.total_items,
        )

    async def get_update_impact(
        ctx: Context[object, object],
        package_id: Annotated[
            NonBlank,
            Field(min_length=1, description="Exact Action1 software package ID."),
        ],
        version_id: Annotated[
            NonBlank,
            Field(min_length=1, description="Exact version ID within package_id."),
        ],
        org_id: OrganizationId = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[UpdateImpact]:
        """Get one exact package version and its affected endpoints.

        Use IDs from missing-update listing. Repository version details may omit listing approval
        and update type. The cursor independently advances repository CVEs and affected endpoints;
        exhausted sides return no repeated entries. Impact does not verify deployment.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        position = cursors.decode_impact(cursor)
        version = await update_reader.get_update_version(
            resolved_org_id,
            package_id,
            version_id,
            cve_offset=position.cve_offset,
            fingerprint=position.fingerprint,
        )
        endpoints = (
            Page[UpdateAffectedEndpoint](items=[], total_items=position.endpoint_total)
            if position.endpoints_done
            else await update_reader.list_affected_endpoints(
                resolved_org_id,
                package_id,
                version_id,
                offset=position.endpoint_offset,
                limit=limit,
            )
        )
        endpoints_done = position.endpoints_done or endpoints.next_offset is None
        next_position = None
        if not endpoints_done or version.next_offset is not None:
            next_position = ImpactContinuation(
                endpoint_offset=(
                    endpoints.next_offset
                    if endpoints.next_offset is not None
                    else position.endpoint_offset + len(endpoints.items)
                ),
                endpoints_done=endpoints_done,
                endpoint_total=endpoints.total_items,
                cve_offset=version.next_offset,
                fingerprint=version.fingerprint,
            )
        warnings = [FRESHNESS_WARNING]
        if version.data.security_cves_partial:
            warnings.append(CVE_FRAGMENT_WARNING)
            warnings.append(
                "Impact continuation advances CVEs and affected endpoints independently; "
                "an exhausted side returns no repeated entries. total_items counts endpoints."
            )
        return ToolResult.build(
            data=UpdateImpact(
                update=version.data,
                affected_endpoints=endpoints.items,
                affected_endpoints_offset=position.endpoint_offset,
            ),
            partial=version.data.security_cves_partial,
            org_ids=(resolved_org_id,),
            warnings=tuple(warnings),
            next_cursor=cursors.encode_position(next_position),
            total_items=endpoints.total_items,
        )

    server.register(
        name="action1_list_missing_updates",
        title="List missing updates",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(list_missing_updates)
    server.register(
        name="action1_get_update_impact",
        title="Get update impact",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(get_update_impact)
