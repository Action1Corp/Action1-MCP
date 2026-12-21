"""MCP tools for missing-update and update-impact evidence."""

from contextlib import suppress
from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import AfterValidator, Field

from action1_mcp.adapters.updates import (
    PackageMismatch,
    UpdateReader,
    parse_date_filter,
)
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, page_budget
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
    UpdateVersionEvidence,
)
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.pagination import ImpactContinuation, Page
from action1_mcp.scope import ConnectionScope

FRESHNESS_WARNING = "Action1 does not expose source freshness for update inventory"
CVE_FRAGMENT_WARNING = (
    "cves.ids is a fragment at cves.offset of cves.total entries "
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

        To find devices missing an update, pass its package_id and version_id to
        action1_get_update_impact. CVEs alone cannot identify a missing package version.
        For group readiness use action1_get_patch_readiness. SLA and latest-version filters
        apply only to organization reads. Dates may be unknown.
        A row may recur with a later CVE fragment; follow next_cursor on this same tool to finish
        its CVEs, merging package/version IDs by cves.offset. Counts are unique updates.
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
        if any(item.cves.partial for item in page.items):
            warnings.append(CVE_FRAGMENT_WARNING)
            warnings.append("total_items counts unique updates, not repeated CVE fragments")
        if released_since is not None:
            warnings.append("updates with an unknown release date are retained")
            warnings.append(
                "release-filtered total is unknown; upstream total includes older updates"
            )
        return ToolResult.build(
            data=page.items,
            partial=any(item.cves.partial for item in page.items),
            org_ids=(resolved_org_id,),
            warnings=tuple(warnings),
            next_cursor=cursors.encode_position(page.continuation),
            total_items=page.total_items,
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
        """Find devices missing one exact update and read its repository version and CVEs.

        Use IDs from missing-update listing. Repository version details may omit listing approval
        and update type. The cursor independently advances repository CVEs and affected endpoints;
        exhausted sides return no repeated entries. A repository package mismatch leaves only
        the requested IDs and independent endpoint evidence. Impact does not verify deployment.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        position = cursors.decode_impact(cursor)
        version = None
        if position.cve_offset is not None or position.fingerprint is not None:
            with suppress(PackageMismatch):
                version = await update_reader.get_update_version(
                    resolved_org_id,
                    package_id,
                    version_id,
                    cve_offset=position.cve_offset,
                    fingerprint=position.fingerprint,
                )
        detail = (
            version.data
            if version
            else UpdateVersionEvidence(package_id=package_id, version_id=version_id)
        )
        endpoints = (
            Page[UpdateAffectedEndpoint](items=[], total_items=position.endpoint_total)
            if position.endpoints_done
            else await update_reader.list_affected_endpoints(
                resolved_org_id,
                package_id,
                version_id,
                max_bytes=page_budget(resolved_org_id, detail),
                offset=position.endpoint_offset,
                limit=limit,
            )
        )
        endpoints_done = position.endpoints_done or endpoints.next_offset is None
        next_position = None
        next_cve = version.next_offset if version else None
        if not endpoints_done or next_cve is not None:
            next_position = ImpactContinuation(
                endpoint_offset=(
                    endpoints.next_offset
                    if endpoints.next_offset is not None
                    else position.endpoint_offset + len(endpoints.items)
                ),
                endpoints_done=endpoints_done,
                endpoint_total=endpoints.total_items,
                cve_offset=next_cve,
                fingerprint=version.fingerprint if version else None,
            )
        warnings = [FRESHNESS_WARNING]
        if version is None:
            warnings.append(
                "Repository returned a different package. Version details and CVEs are unknown. "
                "Affected endpoints use only the exact requested package and version IDs."
            )
        elif detail.cves.partial:
            warnings.append(CVE_FRAGMENT_WARNING)
            warnings.append(
                "Impact continuation advances CVEs and affected endpoints independently; "
                "an exhausted side returns no repeated entries. total_items counts endpoints."
            )
        return ToolResult.build(
            data=UpdateImpact(
                update=detail,
                affected_endpoints=endpoints.items,
                affected_endpoints_offset=position.endpoint_offset,
            ),
            partial=version is None or detail.cves.partial,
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
