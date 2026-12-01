"""MCP tools for bounded read-only operational workflows."""

from typing import Annotated

from pydantic import Field, StrictBool

from action1_mcp.limits import bounded_prefix
from action1_mcp.mcp_models.inputs import JSON_INTEGER, NonBlank
from action1_mcp.mcp_models.parameters import OrganizationId
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_models.updates import SecuritySeverity
from action1_mcp.mcp_models.vulnerabilities import VulnerabilitySeverityFilter
from action1_mcp.mcp_models.workflows import FleetBrief, PatchReadiness
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import (
    CallerInputError,
    RequestFields,
    ToolServer,
    typed_request_validator,
)
from action1_mcp.scope import ConnectionScope
from action1_mcp.workflows import (
    MAX_FLEET_WINDOW_DAYS,
    MAX_PATCH_GROUPS,
    MAX_WORKFLOW_ORGANIZATIONS,
    OperationalWorkflowReader,
    parse_aware_deadline,
    validate_group_ids,
    validate_organization_list,
)


class _FleetScope(RequestFields):
    org_ids: tuple[str, ...]


class _PatchArguments(RequestFields):
    group_ids: tuple[str, ...]
    deadline: str


def register_workflow_tools(
    server: ToolServer,
    workflow_reader: OperationalWorkflowReader,
    settings: ConnectionScope,
) -> None:
    """Register bounded fleet-brief and patch-readiness tools."""

    def validate_fleet_arguments(request: _FleetScope) -> None:
        try:
            validate_organization_list(request.org_ids)
        except ValueError as error:
            raise CallerInputError("invalid organization list") from error

    def validate_patch_arguments(request: _PatchArguments) -> None:
        try:
            validate_group_ids(request.group_ids)
            parse_aware_deadline(request.deadline)
        except ValueError as error:
            raise CallerInputError("invalid patch-readiness arguments") from error

    async def get_fleet_brief(
        org_ids: Annotated[
            tuple[NonBlank, ...],
            Field(
                min_length=1,
                max_length=MAX_WORKFLOW_ORGANIZATIONS,
                description=(
                    f"One through {MAX_WORKFLOW_ORGANIZATIONS} exact organization IDs "
                    "from the configured allowlist."
                ),
            ),
        ],
        window_days: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_FLEET_WINDOW_DAYS,
                description="Recent-operation evidence window in days.",
            ),
            JSON_INTEGER,
        ] = 7,
        severity: Annotated[
            VulnerabilitySeverityFilter,
            Field(
                description="Exact vulnerability severity category; higher categories are excluded."
            ),
        ] = "Critical",
        include_unknown: Annotated[
            StrictBool,
            Field(description="Include explicit unknown endpoint and operation states."),
        ] = True,
    ) -> ToolResult[FleetBrief]:
        """Compute per-organization fleet risk from endpoints, vulnerabilities and automation runs.

        Page/time limits can make counts lower bounds; inspect partial, timed_out and
        source_failures. Operation sample/population counts are before window filtering; use
        sampled_operation_count_since_cutoff for dated operations at or after the UTC cutoff.
        Saved report rows use action1_get_report_snapshot.
        """
        brief = await workflow_reader.get_fleet_brief(
            org_ids,
            window_days=window_days,
            severity=severity,
            include_unknown=include_unknown,
        )
        organizations, capped = bounded_prefix(brief.organizations)
        if capped:
            brief = FleetBrief.model_validate(
                brief.model_dump() | {"organizations": organizations, "partial": True}
            )
        warnings: list[str] = [
            "source freshness is unknown unless an underlying row provides it",
            "sampled_operation_count and total_operation_count describe the source before the "
            "window filter, not operations within window_days. "
            "sampled_operation_count_since_cutoff "
            "counts sampled operations with known start times at or after the UTC cutoff. There "
            "is no upper time bound: future timestamps also count. failed_operation_count and "
            "pending_operation_count use the same cutoff; zero does not exclude older failures "
            "or pending operations in the source sample. Unknown timestamps are "
            "excluded and may qualify. Sample counts are not exhaustive period totals. "
            "unknown_operation_count can overlap sampled_operation_count_since_cutoff; "
            "do not add them.",
        ]
        if capped:
            warnings.append(
                "organization byte budget reached; partial snapshot without continuation"
            )
        if any(item.counts_are_lower_bounds for item in brief.organizations):
            warnings.append("one or more organization counts are lower bounds")
        if any(item.unknown_vulnerability_count for item in brief.organizations):
            warnings.append(
                "vulnerability remediation or KEV evidence is unknown; risk counts are lower bounds"
            )
        if brief.timed_out:
            warnings.append("workflow duration budget expired")
        if any(item.source_failures for item in brief.organizations):
            warnings.append("one or more workflow sources failed; inspect source_failures")
        return ToolResult.build(
            data=brief,
            org_ids=tuple(item.org_id for item in brief.organizations),
            partial=brief.partial,
            warnings=tuple(warnings),
        )

    async def get_patch_readiness(
        group_ids: Annotated[
            tuple[NonBlank, ...],
            Field(
                min_length=1,
                max_length=MAX_PATCH_GROUPS,
                description=f"One through {MAX_PATCH_GROUPS} exact endpoint-group IDs.",
            ),
        ],
        deadline: Annotated[
            NonBlank,
            Field(
                min_length=1,
                description="ISO 8601 timestamp with a timezone offset to classify deadline risk.",
                json_schema_extra={
                    "format": "date-time",
                    "examples": ["2026-10-06T23:59:59+03:00"],
                },
            ),
        ],
        org_id: OrganizationId = None,
        severity: Annotated[
            SecuritySeverity,
            Field(description="Exact update severity category; higher categories are excluded."),
        ] = "Critical",
        include_unknown: Annotated[
            StrictBool,
            Field(description="Retain candidates with unknown targeting or decision evidence."),
        ] = True,
    ) -> ToolResult[PatchReadiness]:
        """Prepare bounded patch-readiness evidence for exact groups and a deadline.

        Review target match, approval, offline/server/reboot risks and unknowns. Incomplete
        candidates need review; an empty list establishes neither readiness nor unreadiness.
        """
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        readiness = await workflow_reader.get_patch_readiness(
            resolved_org_id,
            group_ids,
            deadline=deadline,
            severity=severity,
            include_unknown=include_unknown,
        )
        candidates, capped = bounded_prefix(readiness.candidates)
        if capped:
            readiness = PatchReadiness.model_validate(
                readiness.model_dump() | {"candidates": candidates, "partial": True}
            )
        warnings: list[str] = ["patch readiness is evidence, not an execution or safety claim"]
        if capped:
            warnings.append("candidate byte budget reached; snapshot is partial; no continuation")
        if readiness.partial:
            warnings.append("patch readiness is partial or contains lower-bound target counts")
        if readiness.timed_out:
            warnings.append("workflow duration budget expired")
        if readiness.source_failures:
            warnings.append("one or more workflow sources failed; inspect source_failures")
        if any(item.security_cves_partial for item in readiness.candidates):
            warnings.append(
                "CVE lists are bounded snapshots. To retrieve the full organization-source CVEs, "
                "use action1_list_missing_updates with selection.scope=organization, this org_id "
                "and the same severity/only_latest filters; follow its next_cursor and merge "
                "matching package_id/version_id fragments by security_cves_offset. "
                "Repository impact may contain different CVE evidence."
            )
        return ToolResult.build(
            data=readiness,
            org_ids=(resolved_org_id,),
            partial=readiness.partial,
            warnings=tuple(warnings),
        )

    server.register(
        name="action1_get_fleet_brief",
        title="Compute fleet risk brief",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
        validate_request=typed_request_validator(_FleetScope, validate_fleet_arguments),
    )(get_fleet_brief)
    server.register(
        name="action1_get_patch_readiness",
        title="Get patch readiness",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
        validate_request=typed_request_validator(_PatchArguments, validate_patch_arguments),
    )(get_patch_readiness)
