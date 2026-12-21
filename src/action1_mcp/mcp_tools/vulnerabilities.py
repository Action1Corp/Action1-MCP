"""MCP tools for vulnerability lists and bounded CVE impact evidence."""

from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import Field, StrictBool

from action1_mcp.adapters.vulnerabilities import (
    MAX_CVE_FILTERS,
    VulnerabilityReader,
    normalize_cve_filters,
    validate_remediation_day_range,
)
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, page_budget
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.inputs import JSON_INTEGER, NonBlank, OptionalNonBlank
from action1_mcp.mcp_models.parameters import OrganizationId, PageCursor, PageLimit
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_models.vulnerabilities import (
    CisaEvidence,
    RemediationStatusFilter,
    VulnerabilityImpact,
    VulnerabilityRemediation,
    VulnerabilitySeverityFilter,
    VulnerabilitySummary,
)
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import (
    CallerInputError,
    RequestFields,
    ToolServer,
    typed_request_validator,
)
from action1_mcp.scope import ConnectionScope

FRESHNESS_WARNING = "Action1 does not expose source freshness for vulnerability inventory"


class _VulnerabilityFilters(RequestFields):
    cve_ids: tuple[str, ...]
    remediation_days_min: int | None
    remediation_days_max: int | None


class _CveSelection(RequestFields):
    cve_id: str


def register_vulnerability_tools(
    server: ToolServer,
    vulnerability_reader: VulnerabilityReader,
    settings: ConnectionScope,
) -> None:
    """Register read-only vulnerability tools."""

    def validate_vulnerability_filters(request: _VulnerabilityFilters) -> None:
        try:
            normalize_cve_filters(request.cve_ids)
            validate_remediation_day_range(
                request.remediation_days_min, request.remediation_days_max
            )
        except ValueError as error:
            raise CallerInputError("invalid vulnerability filters") from error

    def validate_cve(request: _CveSelection) -> None:
        try:
            normalize_cve_filters((request.cve_id,))
        except ValueError as error:
            raise CallerInputError("invalid CVE ID") from error

    async def list_vulnerabilities(
        ctx: Context[object, object],
        org_id: OrganizationId = None,
        endpoint_id: Annotated[
            OptionalNonBlank,
            Field(min_length=1, description="Optional exact endpoint ID to restrict findings."),
        ] = None,
        cve_ids: Annotated[
            tuple[NonBlank, ...],
            Field(
                max_length=MAX_CVE_FILTERS,
                description="Optional exact CVE IDs, such as CVE-2025-1234.",
            ),
        ] = (),
        severity: Annotated[
            VulnerabilitySeverityFilter | None,
            Field(description="Optional Action1 vulnerability severity filter."),
        ] = None,
        cisa_kev: Annotated[
            CisaEvidence | None,
            Field(
                description="Use Yes for CISA KEV findings or No for explicit non-members. "
                "Omit for all. Follow next_cursor even across empty pages."
            ),
        ] = None,
        remediable: Annotated[
            StrictBool | None,
            Field(
                description=(
                    "Optional page-local remediation-availability filter; null preserves unknowns. "
                    "A filtered matching total is unknown; continue across empty partial pages."
                )
            ),
        ] = None,
        remediation_status: Annotated[
            RemediationStatusFilter | None,
            Field(description="Optional documented SLA/remediation status filter."),
        ] = None,
        remediation_days_min: Annotated[
            int | None,
            Field(ge=0, description="Optional minimum days in the remediation deadline window."),
            JSON_INTEGER,
        ] = None,
        remediation_days_max: Annotated[
            int | None,
            Field(ge=0, description="Optional maximum days in the remediation deadline window."),
            JSON_INTEGER,
        ] = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[VulnerabilitySummary]]:
        """List vulnerability findings for an organization, endpoint, or CVE set.

        Use action1_get_vulnerability_impact for CVE drill-down. Freshness and remediation may be
        unknown, including on empty partial pages.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await vulnerability_reader.list_vulnerabilities(
            resolved_org_id,
            endpoint_id=endpoint_id,
            cve_ids=cve_ids,
            severity=severity,
            cisa_kev=cisa_kev,
            remediable=remediable,
            remediation_status=remediation_status,
            remediation_days_min=remediation_days_min,
            remediation_days_max=remediation_days_max,
            offset=cursors.decode(cursor),
            limit=limit,
        )
        warnings = [FRESHNESS_WARNING]
        if cisa_kev is not None or remediable is not None:
            warnings.append(
                "Local filters exclude unknown values. Matching total is unknown. "
                "Follow next_cursor even across empty pages."
            )
        nested_partial = any(item.nested_evidence_partial for item in page.items)
        if nested_partial:
            warnings.append("nested product/remediation evidence was capped")
        return ToolResult.build(
            data=page.items,
            org_ids=(resolved_org_id,),
            partial=nested_partial,
            warnings=tuple(warnings),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def list_vulnerability_remediations(
        ctx: Context[object, object],
        cve_id: Annotated[
            NonBlank,
            Field(min_length=1, description="Exact CVE ID, such as CVE-2025-1234."),
        ],
        org_id: OrganizationId = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[VulnerabilityRemediation]]:
        """List compensating controls recorded for one exact CVE.

        Recorded controls are separate from available patch packages and absent evidence.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        page = await vulnerability_reader.list_remediations(
            resolved_org_id,
            cve_id,
            offset=cursors.decode(cursor),
            limit=limit,
        )
        text_partial = any(item.comment_truncated for item in page.items)
        warnings: list[str] = []
        if text_partial:
            warnings.append("one or more remediation comments were truncated")
        return ToolResult.build(
            data=page.items,
            org_ids=(resolved_org_id,),
            partial=text_partial,
            warnings=tuple(warnings),
            next_cursor=cursors.encode(page.next_offset),
            total_items=page.total_items,
        )

    async def get_vulnerability_impact(
        ctx: Context[object, object],
        cve_id: Annotated[
            NonBlank,
            Field(min_length=1, description="Exact CVE ID, such as CVE-2025-1234."),
        ],
        org_id: OrganizationId = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[VulnerabilityImpact]:
        """Get one exact CVE's detail, remediation identifiers, and affected endpoints.

        The cursor pages affected endpoints. CVE impact cannot establish exploitability,
        remediation success or a missing update. For a package use action1_get_update_impact.
        """
        cursors = CursorCodec.for_context(ctx)
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        summary = await vulnerability_reader.get_vulnerability_summary(
            resolved_org_id,
            cve_id,
        )
        detail = await vulnerability_reader.get_vulnerability_detail(
            resolved_org_id,
            cve_id,
        )
        endpoints = await vulnerability_reader.list_affected_endpoints(
            resolved_org_id,
            cve_id,
            max_bytes=page_budget(resolved_org_id, summary, detail),
            offset=cursors.decode(cursor),
            limit=limit,
        )
        nested_partial = summary.nested_evidence_partial or any(
            endpoint.product_evidence_partial for endpoint in endpoints.items
        )
        warnings = [FRESHNESS_WARNING]
        if nested_partial:
            warnings.append("nested product/remediation evidence was capped")
        return ToolResult.build(
            data=VulnerabilityImpact(
                vulnerability=summary,
                detail=detail,
                affected_endpoints=endpoints.items,
            ),
            org_ids=(resolved_org_id,),
            partial=nested_partial,
            warnings=tuple(warnings),
            next_cursor=cursors.encode(endpoints.next_offset),
            total_items=endpoints.total_items,
        )

    server.register(
        name="action1_list_vulnerabilities",
        title="List vulnerabilities",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
        validate_request=typed_request_validator(
            _VulnerabilityFilters, validate_vulnerability_filters
        ),
    )(list_vulnerabilities)
    server.register(
        name="action1_get_vulnerability_impact",
        title="Get vulnerability impact",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
        validate_request=typed_request_validator(_CveSelection, validate_cve),
    )(get_vulnerability_impact)
    server.register(
        name="action1_list_vulnerability_remediations",
        title="List vulnerability compensating controls",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
        validate_request=typed_request_validator(_CveSelection, validate_cve),
    )(list_vulnerability_remediations)
