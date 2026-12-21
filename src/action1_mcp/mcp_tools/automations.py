"""Read-only schedule and execution operations with precise identities."""

from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import Field

from action1_mcp.adapters.automations import AutomationReader, parse_start_time
from action1_mcp.limits import DEFAULT_PAGE_LIMIT
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.automations import (
    AutomationDefinition,
    AutomationDeploymentEvidence,
    AutomationEndpointDetails,
    AutomationEndpointResult,
    AutomationInstanceSummary,
    AutomationScheduleSummary,
    AutomationStatus,
    OperationStatus,
)
from action1_mcp.mcp_models.inputs import NonBlank, OptionalNonBlank
from action1_mcp.mcp_models.parameters import OrganizationId, PageCursor, PageLimit, SearchQuery
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.scope import ConnectionScope


def run_chronology(rows: list[AutomationInstanceSummary]) -> tuple[str, ...]:
    """Describe only the chronology proved by this page."""
    if not rows:
        return ()
    starts = [(parse_start_time(row.start_time), row.upstream_status) for row in rows]
    if any(start is None for start, _ in starts):
        return ("Missing start times prevent identifying the latest run on this page.",)
    latest = max(start for start, _ in starts if start is not None)
    statuses = sorted({status or "unknown" for start, status in starts if start == latest})
    summary = (
        f"The latest run on this page started at {latest.isoformat()} ({', '.join(statuses)})."
    )
    if "Error" not in statuses and any(status == "Error" for _, status in starts):
        summary += " All runs with Error status on this page started earlier."
    return (summary,)


def register_automation_tools(
    server: ToolServer, automation_reader: AutomationReader, settings: ConnectionScope
) -> None:
    """Register bounded reads without caller-selected modes or ambiguous object IDs."""

    async def list_automation_schedules(
        ctx: Context[object, object],
        org_id: OrganizationId = None,
        query: SearchQuery = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[AutomationScheduleSummary]]:
        """List configured schedules. For run history use action1_list_automation_instances.

        Use last_instance_id for outcomes. If null, match the schedule ID to definition_id
        in run history. A missing reference alone says nothing about prior runs.
        """
        cursors = CursorCodec.for_context(ctx)
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await automation_reader.list_schedules(
            org, query=query, offset=cursors.decode(cursor), limit=limit
        )
        return ToolResult.build(
            data=page.items,
            org_ids=(org,),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def list_automation_instances(
        ctx: Context[object, object],
        org_id: OrganizationId = None,
        query: SearchQuery = None,
        endpoint_id: Annotated[
            OptionalNonBlank, Field(description="Exact endpoint ID filter.")
        ] = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[AutomationInstanceSummary]]:
        """List automation runs with instance IDs, statuses and recorded times.

        Compare start_time to find the latest run. A failure may precede a later success.
        Use instance IDs for details.
        """
        cursors = CursorCodec.for_context(ctx)
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await automation_reader.list_instances(
            org, query=query, endpoint_id=endpoint_id, offset=cursors.decode(cursor), limit=limit
        )
        return ToolResult.build(
            data=page.items,
            warnings=run_chronology(page.items),
            org_ids=(org,),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def get_automation_definition(
        automation_id: Annotated[
            NonBlank, Field(description="Schedule ID from action1_list_automation_schedules.")
        ],
        org_id: OrganizationId = None,
    ) -> ToolResult[AutomationDefinition]:
        """Read a schedule's bounded actions, targets, timing and retry configuration.

        Requires a schedule ID. Configuration does not establish historical targeting or future
        execution success.
        """
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        definition = await automation_reader.get_automation_definition(org, automation_id)
        partial = definition.actions_partial or definition.targets_partial
        return ToolResult.build(
            data=definition,
            org_ids=(org,),
            partial=partial,
            warnings=(("automation actions or targets were capped",) if partial else ()),
        )

    async def get_automation_deployment_statuses(
        automation_id: Annotated[
            NonBlank, Field(description="Schedule ID from action1_list_automation_schedules.")
        ],
        org_id: OrganizationId = None,
    ) -> ToolResult[AutomationDeploymentEvidence]:
        """Read bounded package deployment statistics for one automation schedule.

        Counts and rates describe recorded deployments; capped statistics have no continuation.
        """
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        snapshot = await automation_reader.get_deployment_statuses(org, automation_id)
        evidence = snapshot.data
        return ToolResult.build(
            data=evidence,
            org_ids=(org,),
            partial=evidence.partial,
            warnings=(("automation deployment statuses were capped",) if evidence.partial else ()),
            total_items=snapshot.total_items,
        )

    async def get_automation_instance_results(
        ctx: Context[object, object],
        instance_id: Annotated[
            NonBlank,
            Field(description="Instance ID from discovery or a schedule's last_instance_id."),
        ],
        org_id: OrganizationId = None,
        status: Annotated[
            AutomationStatus | None, Field(description="Exact endpoint outcome filter.")
        ] = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[AutomationEndpointResult]]:
        """Read bounded endpoint outcomes for one exact execution instance.

        The cursor pages endpoint outcomes. A failed endpoint identifies a problem in this
        execution only. Check run chronology in action1_list_automation_instances.
        """
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        cursors = CursorCodec.for_context(ctx)
        page = await automation_reader.list_endpoint_results(
            org, instance_id, status=status, offset=cursors.decode(cursor), limit=limit
        )
        return ToolResult.build(
            data=page.items,
            org_ids=(org,),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def get_automation_instance_status(
        instance_id: Annotated[
            NonBlank, Field(description="Instance ID from action1_list_automation_instances.")
        ],
        org_id: OrganizationId = None,
    ) -> ToolResult[OperationStatus]:
        """Read recorded overall status, timing and progress for one execution instance.

        Returns immediately without waiting for completion. Pending or absent timing does not
        confirm success.
        """
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        return ToolResult.build(
            data=await automation_reader.get_operation_status(org, instance_id), org_ids=(org,)
        )

    async def get_automation_endpoint_details(
        instance_id: Annotated[NonBlank, Field(description="Exact execution instance ID.")],
        endpoint_id: Annotated[
            NonBlank, Field(description="Endpoint ID returned by instance results.")
        ],
        org_id: OrganizationId = None,
    ) -> ToolResult[AutomationEndpointDetails]:
        """Read bounded sanitized action steps for one endpoint in one execution instance.

        Resolve IDs from instance discovery and endpoint results. Failure categories do not
        establish cause.
        """
        org = resolve_organization_id(org_id, settings.allowed_org_ids)
        details = await automation_reader.get_endpoint_details(org, instance_id, endpoint_id)
        return ToolResult.build(
            data=details,
            org_ids=(org,),
            partial=details.partial,
            warnings=(("automation endpoint action steps were capped",) if details.partial else ()),
        )

    for name, title, handler in (
        (
            "action1_list_automation_schedules",
            "Find automation schedules",
            list_automation_schedules,
        ),
        (
            "action1_list_automation_instances",
            "List automation runs",
            list_automation_instances,
        ),
        (
            "action1_get_automation_definition",
            "Read automation configuration",
            get_automation_definition,
        ),
        (
            "action1_get_automation_deployment_statuses",
            "Read deployment statistics",
            get_automation_deployment_statuses,
        ),
        (
            "action1_get_automation_instance_results",
            "Read execution endpoint outcomes",
            get_automation_instance_results,
        ),
        (
            "action1_get_automation_instance_status",
            "Read execution status",
            get_automation_instance_status,
        ),
        (
            "action1_get_automation_endpoint_details",
            "Read endpoint execution steps",
            get_automation_endpoint_details,
        ),
    ):
        server.register(name=name, title=title, annotations=READ_ONLY_TOOL_ANNOTATIONS)(handler)
