"""Shared synthetic application test support."""

from collections.abc import Mapping
from unittest.mock import AsyncMock

import anyio
from mcp.server import MCPServer

from action1_mcp.adapters.automations import AutomationReader
from action1_mcp.adapters.context import ContextReader
from action1_mcp.adapters.endpoints import EndpointReader
from action1_mcp.adapters.reports import ReportReader
from action1_mcp.adapters.updates import UpdatePage, UpdateReader, UpdateVersionPage
from action1_mcp.adapters.vulnerabilities import VulnerabilityReader
from action1_mcp.config import Settings
from action1_mcp.mcp_models.audit import AuditEvent
from action1_mcp.mcp_models.automations import (
    AutomationActionSummary,
    AutomationDefinition,
    AutomationDeploymentEvidence,
    AutomationDeploymentStatus,
    AutomationEndpointDetails,
    AutomationEndpointResult,
    AutomationEndpointStep,
    AutomationInstanceSummary,
    AutomationScheduleSummary,
    OperationStatus,
)
from action1_mcp.mcp_models.context import OrganizationSummary, SearchResult
from action1_mcp.mcp_models.endpoints import (
    EndpointSummary,
    InstalledSoftware,
    InstalledSoftwareSummary,
)
from action1_mcp.mcp_models.reports import (
    ReportDrilldownEvidence,
    ReportErrorEvidence,
    ReportFilters,
    ReportGeneration,
    ReportRunEvidence,
    ReportStatus,
    ReportSummary,
    ReturnedRows,
)
from action1_mcp.mcp_models.updates import (
    MissingUpdate,
    UpdateAffectedEndpoint,
    UpdateVersionEvidence,
)
from action1_mcp.mcp_models.vulnerabilities import (
    VulnerabilityDetail,
    VulnerabilityRemediation,
    VulnerabilitySummary,
    VulnerableEndpoint,
)
from action1_mcp.pagination import Page, Snapshot, UpdateContinuation
from action1_mcp.server import create_server
from action1_mcp.workflows import OperationalWorkflowReader

EXPECTED_TOOL_NAMES = (
    "action1_get_connection_info",
    "action1_list_organizations",
    "action1_search",
    "action1_list_endpoints",
    "action1_get_endpoint",
    "action1_list_installed_software",
    "action1_list_endpoint_groups",
    "action1_list_group_members",
    "action1_list_missing_updates",
    "action1_get_update_impact",
    "action1_list_vulnerabilities",
    "action1_get_vulnerability_impact",
    "action1_list_vulnerability_remediations",
    "action1_list_reports",
    "action1_get_report_snapshot",
    "action1_get_report_status",
    "action1_get_report_drilldown",
    "action1_list_automation_schedules",
    "action1_list_automation_instances",
    "action1_get_automation_definition",
    "action1_get_automation_deployment_statuses",
    "action1_get_automation_instance_results",
    "action1_get_automation_instance_status",
    "action1_get_automation_endpoint_details",
    "action1_list_audit_events",
    "action1_get_fleet_brief",
    "action1_get_patch_readiness",
)


class EndpointFixture:
    def __init__(self) -> None:
        self.list_endpoints = AsyncMock(
            return_value=Page(
                items=[EndpointSummary(id="endpoint-1", name="WS-104", status="Connected")],
                next_offset=1,
            )
        )
        self.list_software_inventory = AsyncMock(
            return_value=Page(
                items=[
                    InstalledSoftwareSummary(
                        row_id="software-row-1",
                        name="Java Runtime",
                        version="8.0.451",
                        endpoint_count=14,
                        response_type="live",
                    )
                ],
                total_items=1,
            )
        )
        self.list_installed_software = AsyncMock(return_value=Page(items=[]))
        self.list_groups = AsyncMock(return_value=Page(items=[], next_offset=1))
        self.list_group_members = AsyncMock(return_value=Page(items=[], next_offset=1))

    async def get_endpoint(
        self, org_id: str, endpoint_id: str, **_unused: object
    ) -> EndpointSummary:
        return EndpointSummary(id=endpoint_id, name="WS-104", status="Connected")

    async def resolve_endpoint_name(
        self, org_id: str, endpoint_name: str, **_unused: object
    ) -> EndpointSummary:
        return EndpointSummary(id="endpoint-1", name=endpoint_name, status="Connected")


class OrganizationCatalog:
    def __init__(self, ids: list[str]) -> None:
        self.ids = ids

    async def get_json_object(
        self,
        path: str,
        *,
        query: Mapping[str, str | int | float | bool | None] | None = None,
    ) -> dict[str, object]:
        if path == "/me":
            return {"id": "user-1"}
        assert query is not None
        offset = int(str(query["from"]))
        count = offset + int(str(query["limit"])) - 1
        return {
            "items": [{"id": value, "name": value} for value in self.ids[offset : offset + count]],
            "total_items": str(len(self.ids)),
            "next_page": "",
        }


class StubContextReader:
    """Provide validated organization context without upstream access."""

    async def validate_readiness(self) -> tuple[str, ...]:
        return ("org-1",)

    async def list_organizations(
        self,
        *,
        query: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> Page[OrganizationSummary]:
        return Page(
            items=[OrganizationSummary(id="org-1", name="Organization 1")],
            next_offset=1,
        )

    async def search(
        self,
        org_id: str,
        query: str,
    ) -> list[SearchResult]:
        return [
            SearchResult(
                id="report-1",
                type="Report",
                name="Patch report",
                org_id=org_id,
            )
        ]


class DelayedContextReader(StubContextReader):
    def __init__(self, validation_error: Exception | None = None) -> None:
        self.calls = 0
        self.started = anyio.Event()
        self.release = anyio.Event()
        self.cancelled = anyio.Event()
        self.validation_error = validation_error

    async def validate_readiness(self) -> tuple[str, ...]:
        self.calls += 1
        self.started.set()
        try:
            await self.release.wait()
        except BaseException:
            self.cancelled.set()
            raise
        if self.validation_error is not None:
            raise self.validation_error
        return ("org-1",)


def make_failing_endpoint_reader(error: Exception) -> EndpointFixture:
    reader = EndpointFixture()
    reader.list_endpoints.side_effect = error
    return reader


class UpdateFixture:
    def __init__(self) -> None:
        self.list_missing_updates = AsyncMock(
            return_value=UpdatePage(
                items=[
                    MissingUpdate(
                        package_id="package-1",
                        version_id="version-1",
                        name="Browser update",
                        update_type="Security Updates",
                        approval_status="Approved",
                    )
                ],
                next_offset=1,
                continuation=UpdateContinuation(offset=1),
            )
        )
        self.list_affected_endpoints = AsyncMock(
            return_value=Page(
                items=[UpdateAffectedEndpoint(endpoint_id="endpoint-1", endpoint_name="WS-1")],
                next_offset=1,
            )
        )

    async def get_update_version(
        self, org_id: str, package_id: str, version_id: str, **_unused: object
    ) -> UpdateVersionPage:
        evidence = UpdateVersionEvidence(
            package_id=package_id,
            version_id=version_id,
            version="10.0",
            security_severity="Important",
        )

        return UpdateVersionPage(data=evidence, fingerprint="a" * 64)


class VulnerabilityFixture:
    def __init__(self) -> None:
        self.list_vulnerabilities = AsyncMock(
            return_value=Page(
                items=[VulnerabilitySummary(cve_id="CVE-2026-1234", nested_evidence_partial=True)],
                next_offset=1,
            )
        )
        self.list_remediations = AsyncMock(
            return_value=Page(
                items=[
                    VulnerabilityRemediation(
                        remediation_id="control-1",
                        product_name="Browser",
                        comment="Network access restricted",
                    )
                ],
                total_items=1,
            )
        )
        self.list_affected_endpoints = AsyncMock(
            return_value=Page(
                items=[VulnerableEndpoint(endpoint_id="endpoint-1", endpoint_name="WS-1")],
                next_offset=1,
            )
        )

    async def get_vulnerability_summary(
        self, org_id: str, cve_id: str, **_unused: object
    ) -> VulnerabilitySummary:
        return VulnerabilitySummary(cve_id=cve_id)

    async def get_vulnerability_detail(
        self, org_id: str, cve_id: str, **_unused: object
    ) -> VulnerabilityDetail:
        return VulnerabilityDetail(cve_id=cve_id)


class ReportFixture:
    def __init__(self) -> None:
        self.list_reports = AsyncMock(
            return_value=Page(items=[ReportSummary(id="report-1", name="Inventory")], next_offset=1)
        )

    async def run_report(
        self, org_id: str, report_id: str, *, filters: ReportFilters, **_unused: object
    ) -> Snapshot[ReportRunEvidence]:
        return Snapshot[ReportRunEvidence](
            data=ReportRunEvidence(
                report_id=report_id,
                applied_filters=filters,
                rows=[],
                generation=ReportGeneration(errors=1),
                returned=ReturnedRows(live=0, cached=0, unknown=0),
            ),
            next_offset=1,
        )

    async def get_report_status(
        self, org_id: str, report_id: str, **_unused: object
    ) -> Snapshot[ReportStatus]:
        return Snapshot[ReportStatus](
            data=ReportStatus(
                report_id=report_id,
                state="partial",
                generation=ReportGeneration(sent=2, live=1, errors=1),
                errors=[ReportErrorEvidence(error_id="error-1", category="timeout")],
            )
        )

    async def get_report_drilldown(
        self,
        org_id: str,
        report_id: str,
        parent_row_id: str,
        *,
        query: str | None = None,
        live_only: bool | None = None,
        **_unused: object,
    ) -> Snapshot[ReportDrilldownEvidence]:
        return Snapshot[ReportDrilldownEvidence](
            data=ReportDrilldownEvidence(
                report_id=report_id,
                parent_row_id=parent_row_id,
                query=query,
                live_only=live_only,
                rows=[],
            ),
            total_items=1,
            next_offset=1,
        )


class AutomationFixture:
    def __init__(self) -> None:
        self.list_schedules = AsyncMock(
            return_value=Page(
                items=[
                    AutomationScheduleSummary(
                        id="automation-1", name="Patch ring", last_instance_id="instance-1"
                    )
                ],
                next_offset=1,
            )
        )
        self.list_instances = AsyncMock(
            return_value=Page(
                items=[AutomationInstanceSummary(id="automation-1", name="Patch ring")],
                next_offset=1,
            )
        )
        self.list_endpoint_results = AsyncMock(
            return_value=Page(
                items=[
                    AutomationEndpointResult(
                        endpoint_id="endpoint-1",
                        endpoint_name="WS-1",
                        upstream_status="Error",
                        state="failure",
                        failure_category="script",
                    )
                ],
                next_offset=1,
            )
        )

    async def get_automation_definition(
        self, org_id: str, automation_id: str, **_unused: object
    ) -> AutomationDefinition:
        return AutomationDefinition(
            automation_id=automation_id,
            name="Patch ring",
            retry_minutes=60,
            actions=(
                AutomationActionSummary(
                    action_id="action-1", name="Deploy update", template_id="deploy_update"
                ),
            ),
        )

    async def get_endpoint_details(
        self, org_id: str, instance_id: str, endpoint_id: str, **_unused: object
    ) -> AutomationEndpointDetails:
        return AutomationEndpointDetails(
            instance_id=instance_id,
            endpoint_id=endpoint_id,
            steps=(
                AutomationEndpointStep(
                    upstream_status="Error",
                    state="failure",
                    action_id="action-1",
                    action_name="Deploy update",
                    failure_category="install",
                ),
            ),
        )

    async def get_deployment_statuses(
        self, org_id: str, automation_id: str, **_unused: object
    ) -> Snapshot[AutomationDeploymentEvidence]:
        return Snapshot[AutomationDeploymentEvidence](
            data=AutomationDeploymentEvidence(
                automation_id=automation_id,
                statuses=(
                    AutomationDeploymentStatus(
                        update_id="package-1",
                        name="Browser",
                        version="10",
                        success_rate=75,
                        deployment_count=3,
                        failure_count=1,
                    ),
                ),
            ),
            total_items=1,
        )

    async def get_operation_status(
        self, org_id: str, operation_id: str, **_unused: object
    ) -> OperationStatus:
        return OperationStatus(
            operation_id=operation_id, name="Patch run", upstream_status="Running", state="pending"
        )


class AuditFixture:
    async def list_audit_events(
        self, allowed_org_ids: tuple[str, ...], *, org_id: str | None, **_unused: object
    ) -> Page[AuditEvent]:
        return Page(
            items=[
                AuditEvent(
                    event_id="101",
                    event="PATCH",
                    timestamp="2026-08-28_08-00-00",
                    org_id=org_id or allowed_org_ids[0],
                    details_partial=True,
                )
            ],
            next_offset=1,
        )


def create_test_server(
    settings: Settings,
    endpoint_reader: EndpointReader | None = None,
    context_reader: ContextReader | None = None,
    report_reader: ReportReader | None = None,
    *,
    vulnerability_reader: VulnerabilityReader | None = None,
    workflow_reader: OperationalWorkflowReader | None = None,
    update_reader: UpdateReader | None = None,
    automation_reader: AutomationReader | None = None,
) -> MCPServer[object]:
    return create_server(
        settings,
        endpoint_reader=endpoint_reader if endpoint_reader is not None else EndpointFixture(),
        context_reader=context_reader if context_reader is not None else StubContextReader(),
        update_reader=update_reader if update_reader is not None else UpdateFixture(),
        vulnerability_reader=vulnerability_reader
        if vulnerability_reader is not None
        else VulnerabilityFixture(),
        report_reader=report_reader if report_reader is not None else ReportFixture(),
        automation_reader=automation_reader
        if automation_reader is not None
        else AutomationFixture(),
        audit_reader=AuditFixture(),
        workflow_reader=workflow_reader,
    )


def make_partial_inventory_reader() -> EndpointFixture:
    reader = EndpointFixture()
    reader.list_installed_software.return_value = Page(
        items=[InstalledSoftware(name="Java", version="8", response_type="cache")],
        next_offset=1,
    )
    return reader
