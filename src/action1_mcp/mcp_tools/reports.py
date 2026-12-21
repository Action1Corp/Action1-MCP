"""Read-only report catalog, current rows, status and drill-down operations."""

from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import Field, StrictBool

from action1_mcp.adapters.reports import ReportReader
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, DEFAULT_REPORT_ERROR_LIMIT
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.inputs import NonBlank, OptionalNonBlank
from action1_mcp.mcp_models.parameters import OrganizationId, PageCursor, PageLimit, SearchQuery
from action1_mcp.mcp_models.reports import (
    ReportDrilldownEvidence,
    ReportFilters,
    ReportRunEvidence,
    ReportStatus,
    ReportSummary,
)
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.scope import ConnectionScope


def register_report_tools(
    server: ToolServer, report_reader: ReportReader, settings: ConnectionScope
) -> None:
    """Register independent operations with exact report identities and concrete outputs."""

    async def list_reports(
        ctx: Context[object, object],
        query: SearchQuery = None,
        category_id: Annotated[
            OptionalNonBlank, Field(description="Exact report-category ID.")
        ] = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[ReportSummary]]:
        """Find saved Action1 reports and IDs for current rows, generation status and drill-down.

        The catalog is enterprise-wide under the configured role; row reads use allowed
        organization scope.
        """
        cursors = CursorCodec.for_context(ctx)
        page = await report_reader.list_reports(
            query=query, category_id=category_id, offset=cursors.decode(cursor), limit=limit
        )
        return ToolResult.build(
            data=page.items,
            warnings=(
                "enterprise-wide catalog; visibility is governed by the configured Action1 role",
            ),
            next_cursor=cursors.encode(page.next_offset),
        )

    async def get_report_snapshot(
        ctx: Context[object, object],
        report_id: Annotated[NonBlank, Field(description="Report ID from action1_list_reports.")],
        org_id: OrganizationId = None,
        query: Annotated[SearchQuery, Field(description="Optional report-row text filter.")] = None,
        endpoint_id: Annotated[
            OptionalNonBlank, Field(description="Exact endpoint ID filter.")
        ] = None,
        live_only: Annotated[
            StrictBool | None,
            Field(
                description="Retain only confirmed live rows. Summary rows may omit freshness; "
                "try include_details=true if this returns no rows."
            ),
        ] = None,
        include_details: Annotated[
            StrictBool,
            Field(
                description="Request detail rows and bounded fields. Details may provide row "
                "freshness omitted by summaries, but live rows are not guaranteed."
            ),
        ] = False,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[ReportRunEvidence]:
        """Read current rows of one saved report.

        Use returned for this page and generation for all requests. Freshness may be unknown.
        For fleet risk or vulnerability counts use action1_get_fleet_brief.
        """
        cursors = CursorCodec.for_context(ctx)
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        filters = ReportFilters(
            query=query,
            endpoint_id=endpoint_id,
            live_only=live_only,
            include_details=include_details,
        )
        snapshot = await report_reader.run_report(
            org, report_id, filters=filters, offset=cursors.decode(cursor), limit=limit
        )
        evidence = snapshot.data
        warnings: list[str] = []
        if live_only is True:
            warnings.append(
                "live-only evidence retains confirmed live rows; filtered totals are unknown"
            )
            if not include_details and not evidence.rows:
                warnings.append(
                    "summary rows may omit freshness; retry with include_details=true and omit "
                    "cursor to start a new traversal; detail rows may still have unknown freshness"
                )
        if evidence.generation.errors:
            warnings.append("report generation contains errors; use action1_get_report_status")
        fields_partial = any(row.fields_partial for row in evidence.rows)
        if fields_partial:
            warnings.append("one or more report rows exceeded field bounds")
        return ToolResult.build(
            data=evidence,
            total_items=snapshot.total_items,
            org_ids=(org,),
            warnings=tuple(warnings),
            partial=live_only is True or bool(evidence.generation.errors) or fields_partial,
            next_cursor=cursors.encode(snapshot.next_offset),
        )

    async def get_report_status(
        ctx: Context[object, object],
        report_id: Annotated[NonBlank, Field(description="Report ID from action1_list_reports.")],
        org_id: OrganizationId = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_REPORT_ERROR_LIMIT,
    ) -> ToolResult[ReportStatus]:
        """Read one report's generation counters and bounded sanitized errors.

        Missing or inconsistent counters leave state unknown. The cursor pages errors.
        """
        cursors = CursorCodec.for_context(ctx)
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        snapshot = await report_reader.get_report_status(
            org, report_id, offset=cursors.decode(cursor), limit=limit
        )
        unknown = snapshot.data.state == "unknown"
        return ToolResult.build(
            data=snapshot.data,
            org_ids=(org,),
            unknown=unknown,
            warnings=(
                ("report state is unknown because counters are missing or inconsistent",)
                if unknown
                else ()
            ),
            next_cursor=cursors.encode(snapshot.next_offset),
        )

    async def get_report_drilldown(
        ctx: Context[object, object],
        report_id: Annotated[NonBlank, Field(description="Exact saved report ID.")],
        parent_row_id: Annotated[
            NonBlank, Field(description="Summary-row ID returned by the report.")
        ],
        org_id: OrganizationId = None,
        query: Annotated[SearchQuery, Field(description="Optional report-row text filter.")] = None,
        live_only: Annotated[
            StrictBool | None, Field(description="Retain confirmed live rows if true.")
        ] = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[ReportDrilldownEvidence]:
        """Read bounded detail rows behind one returned report summary row.

        Use report and parent row IDs from current report rows or software inventory.
        """
        cursors = CursorCodec.for_context(ctx)
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        snapshot = await report_reader.get_report_drilldown(
            org,
            report_id,
            parent_row_id,
            query=query,
            live_only=live_only,
            offset=cursors.decode(cursor),
            limit=limit,
        )
        fields_partial = any(row.fields_partial for row in snapshot.data.rows)
        warnings: list[str] = []
        if live_only is True:
            warnings.append(
                "live-only evidence retains confirmed live rows; filtered totals are unknown"
            )
        if fields_partial:
            warnings.append("one or more drill-down rows exceeded field bounds")
        return ToolResult.build(
            data=snapshot.data,
            org_ids=(org,),
            warnings=tuple(warnings),
            partial=fields_partial or live_only is True,
            next_cursor=cursors.encode(snapshot.next_offset),
            total_items=snapshot.total_items,
        )

    for name, title, handler in (
        ("action1_list_reports", "Find saved Action1 reports", list_reports),
        ("action1_get_report_snapshot", "Read current report rows", get_report_snapshot),
        ("action1_get_report_status", "Read report generation status", get_report_status),
        ("action1_get_report_drilldown", "Read report row details", get_report_drilldown),
    ):
        server.register(name=name, title=title, annotations=READ_ONLY_TOOL_ANNOTATIONS)(handler)
