from dataclasses import dataclass
from typing import Literal, cast
from unittest.mock import call

import anyio
import httpx2
import pytest
from mcp import Client

from action1_mcp.exceptions import AuthenticationFailed, UpstreamUnavailable
from action1_mcp.mcp_models.automations import AutomationInstanceSummary
from action1_mcp.mcp_models.endpoints import EndpointSummary, GroupMember
from action1_mcp.mcp_models.updates import MissingUpdate, ScopedApproval, UpdateAffectedEndpoint
from action1_mcp.mcp_models.vulnerabilities import (
    CisaEvidence,
    RemediationStatus,
    VulnerabilitySummary,
)
from action1_mcp.mcp_models.workflows import PatchReadiness
from action1_mcp.pagination import Page
from action1_mcp.workflows import OperationalWorkflowService
from tests.support.action1_client import make_settings
from tests.support.endpoints import make_endpoints_client
from tests.support.http import mock_api
from tests.support.server import (
    AutomationFixture,
    EndpointFixture,
    UpdateFixture,
    VulnerabilityFixture,
    create_test_server,
)
from tests.support.workflows import NOW


@dataclass(frozen=True)
class WorkflowFixture:
    endpoints: EndpointFixture
    vulnerabilities: VulnerabilityFixture
    updates: UpdateFixture
    automations: AutomationFixture

    def service(self, *, timeout_seconds: float = 20) -> OperationalWorkflowService:
        return OperationalWorkflowService(
            self.endpoints,
            self.vulnerabilities,
            self.updates,
            self.automations,
            clock=lambda: NOW,
            timeout_seconds=timeout_seconds,
        )


@pytest.fixture
def workflow() -> WorkflowFixture:
    readers = WorkflowFixture(
        EndpointFixture(),
        VulnerabilityFixture(),
        UpdateFixture(),
        AutomationFixture(),
    )
    readers.endpoints.list_endpoints.return_value = Page(items=[], total_items=0)
    readers.vulnerabilities.list_vulnerabilities.return_value = Page(items=[], total_items=0)
    readers.automations.list_instances.return_value = Page(items=[], total_items=0)
    return readers


@pytest.fixture
def fleet(workflow: WorkflowFixture) -> WorkflowFixture:
    def endpoints(org_id: str, **_unused: object) -> Page[EndpointSummary]:
        return Page(
            items=[
                EndpointSummary(
                    id=f"{org_id}-offline",
                    name="Offline server",
                    status="Disconnected",
                    online_status="ERROR",
                    reboot_required="Yes",
                ),
                EndpointSummary(
                    id=f"{org_id}-unknown", name="Unknown endpoint", status=None, online_status=None
                ),
            ],
            next_offset=1 if org_id == "org-2" else None,
            total_items=20,
        )

    def automations(org_id: str, **_unused: object) -> Page[AutomationInstanceSummary]:
        return Page(
            items=[
                AutomationInstanceSummary(
                    kind="instance",
                    id=f"{org_id}-failed",
                    name="Failed",
                    upstream_status="Error",
                    start_time="2026-08-27_12-00-00",
                ),
                AutomationInstanceSummary(
                    kind="instance",
                    id=f"{org_id}-pending",
                    name="Pending",
                    upstream_status="Running",
                    start_time="2026-08-28_10-00-00",
                ),
                AutomationInstanceSummary(
                    kind="instance",
                    id=f"{org_id}-unknown",
                    name="Unknown",
                    start_time="not-a-timestamp",
                ),
                AutomationInstanceSummary(
                    kind="instance",
                    id=f"{org_id}-success",
                    name="Success at cutoff",
                    upstream_status="Success",
                    start_time="2026-08-21_12-00-00",
                ),
                AutomationInstanceSummary(
                    kind="instance",
                    id=f"{org_id}-unknown-status",
                    name="Unknown current status",
                    start_time="2026-08-28_10-00-00",
                ),
                AutomationInstanceSummary(
                    kind="instance",
                    id=f"{org_id}-future",
                    name="Future start after cutoff",
                    upstream_status="Success",
                    start_time="2026-08-29_12-00-00",
                ),
                AutomationInstanceSummary(
                    kind="instance",
                    id=f"{org_id}-old",
                    name="Old failure",
                    upstream_status="Error",
                    start_time="2026-08-01_00-00-00",
                ),
            ],
            total_items=9,
        )

    workflow.endpoints.list_endpoints.side_effect = endpoints
    workflow.vulnerabilities.list_vulnerabilities.return_value = Page(
        items=[
            VulnerabilitySummary(
                cve_id=f"CVE-2026-{1001}", cisa_kev="Yes", remediation_status="Overdue"
            )
        ],
        total_items=7,
    )
    workflow.automations.list_instances.side_effect = automations
    return workflow


@pytest.fixture
def patch(workflow: WorkflowFixture) -> WorkflowFixture:
    workflow.endpoints.list_group_members.return_value = Page(
        items=[
            GroupMember(
                id="endpoint-1",
                name="Server 1",
                status="Disconnected",
                online_status="ERROR",
                OS="Windows Server 2025",
                reboot_required="Yes",
            ),
            GroupMember(
                id="endpoint-2",
                name="Workstation 2",
                status="Connected",
                online_status="SUCCESS",
                OS="Windows 11",
            ),
        ]
    )
    workflow.updates.list_missing_updates.return_value = Page(
        items=[
            MissingUpdate(
                package_id="package-ready",
                version_id="version-1",
                name="Approved server update",
                version="1.0",
                security_severity="Critical",
                approval_status="New",
                scoped_approvals=(
                    ScopedApproval(type="Organization", organization_id="org-1", status="Approved"),
                ),
                sla_deadline="2026-08-27T12:00:00Z",
                reboot_needed="Possibly",
                security_cves=("CVE-2026-2001",),
                security_cves_partial=True,
            ),
            MissingUpdate(
                package_id="package-unknown", version_id="version-2", name="Unknown update"
            ),
            MissingUpdate(
                package_id="package-blocked",
                version_id="version-3",
                name="Declined update",
                security_severity="Important",
                approval_status="Declined",
                sla_deadline="2026-09-15T12:00:00Z",
            ),
        ],
        next_offset=1,
        total_items=30,
    )
    impacts = {
        "package-ready": Page(
            items=[UpdateAffectedEndpoint(endpoint_id="endpoint-1", endpoint_name="S1")]
        ),
        "package-unknown": Page(
            items=[UpdateAffectedEndpoint(endpoint_id="outside-group", endpoint_name="Other")],
            next_offset=1,
        ),
        "package-blocked": Page(
            items=[UpdateAffectedEndpoint(endpoint_id="endpoint-2", endpoint_name="W2")]
        ),
    }

    def affected(
        org_id: str, package_id: str, version_id: str, **_unused: object
    ) -> Page[UpdateAffectedEndpoint]:
        return impacts[package_id]

    workflow.updates.list_affected_endpoints.side_effect = affected
    return workflow


@pytest.mark.anyio
async def test_fleet_brief_preserves_scope_budgets_and_unknown_evidence(
    fleet: WorkflowFixture,
) -> None:
    brief = await fleet.service().get_fleet_brief(
        ("org-1", "org-2"),
        window_days=7,
        severity="Critical",
        include_unknown=True,
    )

    assert [item.org_id for item in brief.organizations] == ["org-1", "org-2"]
    assert brief.page_budget_per_organization == 3
    assert fleet.endpoints.list_endpoints.await_args_list == [
        call("org-1", limit=100),
        call("org-2", limit=100),
    ]
    assert fleet.vulnerabilities.list_vulnerabilities.await_args_list == [
        call("org-1", severity="Critical", limit=50),
        call("org-2", severity="Critical", limit=50),
    ]
    assert fleet.automations.list_instances.await_args_list == [
        call("org-1", limit=50),
        call("org-2", limit=50),
    ]
    fleet.updates.list_missing_updates.assert_not_awaited()
    fleet.updates.list_affected_endpoints.assert_not_awaited()
    first = brief.organizations[0]
    assert first.total_endpoint_count == 20
    assert first.total_vulnerability_count == 7
    assert first.total_operation_count == 9
    assert first.sampled_operation_count == 7
    assert first.sampled_operation_count_since_cutoff == 5
    assert first.disconnected_endpoint_ids == ("org-1-offline",)
    assert first.stale_endpoint_ids == ("org-1-offline",)
    assert first.reboot_endpoint_ids == ("org-1-offline",)
    assert first.unknown_endpoint_ids == ("org-1-unknown",)
    assert first.failed_operation_ids == ("org-1-failed",)
    assert first.pending_operation_ids == ("org-1-pending",)
    assert first.unknown_operation_ids == ("org-1-unknown", "org-1-unknown-status")
    assert first.known_exploited_count == first.sla_risk_count == 1
    assert first.evidence_freshness == "unknown"
    assert brief.partial
    assert brief.organizations[1].counts_are_lower_bounds


@pytest.mark.anyio
async def test_fleet_brief_can_hide_unknown_ids_without_hiding_counts(
    fleet: WorkflowFixture,
) -> None:
    brief = await fleet.service().get_fleet_brief(
        ("org-1",),
        window_days=7,
        severity="High",
        include_unknown=False,
    )

    organization = brief.organizations[0]
    assert organization.unknown_endpoint_count == 1
    assert organization.unknown_operation_count == 2
    assert organization.sampled_operation_count_since_cutoff == 5
    assert organization.unknown_endpoint_ids == ()
    assert organization.unknown_operation_ids == ()
    assert organization.counts_are_lower_bounds


@pytest.mark.anyio
async def test_fleet_brief_preserves_prior_evidence_when_later_sources_fail(
    fleet: WorkflowFixture,
) -> None:
    fleet.vulnerabilities.list_vulnerabilities.side_effect = UpstreamUnavailable(
        "sensitive vulnerability failure"
    )
    fleet.automations.list_instances.side_effect = UpstreamUnavailable(
        "sensitive automation failure"
    )
    brief = await fleet.service().get_fleet_brief(
        ("org-1",),
        window_days=7,
        severity="Critical",
        include_unknown=True,
    )

    organization = brief.organizations[0]
    assert organization.sampled_endpoint_count == 2
    assert organization.disconnected_endpoint_ids == ("org-1-offline",)
    assert organization.sampled_vulnerability_count == 0
    assert organization.sampled_operation_count == 0
    assert organization.sampled_operation_count_since_cutoff is None
    assert brief.partial and organization.counts_are_lower_bounds
    assert [failure.source for failure in organization.source_failures] == [
        "vulnerabilities",
        "automations",
    ]
    assert all(
        failure.failure.category == "upstream_unavailable" and failure.failure.retryable is True
        for failure in organization.source_failures
    )
    assert "sensitive" not in organization.model_dump_json()


@pytest.mark.anyio
async def test_fleet_terminal_authentication_failure_is_not_downgraded(
    fleet: WorkflowFixture,
) -> None:
    fleet.vulnerabilities.list_vulnerabilities.side_effect = AuthenticationFailed(
        "credential rejected"
    )
    with pytest.raises(AuthenticationFailed):
        await fleet.service().get_fleet_brief(
            ("org-1",),
            window_days=7,
            severity="Critical",
            include_unknown=True,
        )
    assert fleet.endpoints.list_endpoints.await_count == 1
    assert fleet.vulnerabilities.list_vulnerabilities.await_count == 1
    fleet.automations.list_instances.assert_not_awaited()


@pytest.mark.anyio
async def test_fleet_late_timeout_preserves_completed_endpoint_evidence(
    fleet: WorkflowFixture,
) -> None:
    async def stalled(*_args: object, **_kwargs: object) -> Page[VulnerabilitySummary]:
        await anyio.sleep_forever()
        raise AssertionError("unreachable")

    fleet.vulnerabilities.list_vulnerabilities.side_effect = stalled
    brief = await fleet.service(timeout_seconds=0.01).get_fleet_brief(
        ("org-1", "org-2"),
        window_days=1,
        severity="Critical",
        include_unknown=True,
    )

    organization = brief.organizations[0]
    assert brief.partial and brief.timed_out and organization.timed_out
    assert organization.sampled_endpoint_count == 2
    assert organization.disconnected_endpoint_ids == ("org-1-offline",)
    assert organization.counts_are_lower_bounds

    assert [item.org_id for item in brief.organizations] == ["org-1", "org-2"]
    assert all(item.timed_out and item.counts_are_lower_bounds for item in brief.organizations)
    assert brief.organizations[1].sampled_endpoint_count == 0
    assert organization.sampled_operation_count_since_cutoff is None
    assert brief.organizations[1].sampled_operation_count_since_cutoff is None


@pytest.mark.anyio
async def test_patch_readiness_uses_exact_targets_and_preserves_decision_evidence(
    patch: WorkflowFixture,
) -> None:
    settings = make_settings().model_copy(update={"allowed_org_ids": ("org-1",)})
    async with Client(create_test_server(settings, workflow_reader=patch.service())) as client:
        result = await client.call_tool(
            "action1_get_patch_readiness",
            {
                "group_ids": ["group-1"],
                "deadline": "2026-09-01T12:00:00+00:00",
                "severity": "Critical",
                "include_unknown": True,
            },
        )
    assert not result.is_error
    readiness = PatchReadiness.model_validate(
        cast(dict[str, object], result.structured_content)["data"]
    )

    assert patch.endpoints.list_group_members.await_args_list == [
        call("org-1", "group-1", limit=100)
    ]
    patch.updates.list_missing_updates.assert_awaited_once_with(
        "org-1", severity="Critical", only_latest="Yes", limit=100
    )
    assert patch.updates.list_affected_endpoints.await_count == 3
    assert all(
        entry.kwargs["limit"] == 100
        for entry in patch.updates.list_affected_endpoints.await_args_list
    )
    patch.endpoints.list_endpoints.assert_not_awaited()
    patch.vulnerabilities.list_vulnerabilities.assert_not_awaited()
    patch.automations.list_instances.assert_not_awaited()
    assert readiness.target_endpoint_count == 2
    assert readiness.partial
    assert [candidate.package_id for candidate in readiness.candidates] == [
        "package-ready",
        "package-blocked",
        "package-unknown",
    ]
    ready, blocked, unknown = readiness.candidates
    assert ready.security_cves_partial and ready.evidence_partial
    assert ready.decision_state == "ready"
    assert ready.effective_approval == "Approved"
    assert ready.deadline_risk == "overdue"
    assert ready.affected_target_ids == ("endpoint-1",)
    assert ready.offline_target_ids == ("endpoint-1",)
    assert ready.server_target_ids == ("endpoint-1",)
    assert ready.reboot_target_ids == ("endpoint-1",)
    assert unknown.decision_state == "unknown"
    assert unknown.target_match == "unknown"
    assert unknown.evidence_partial
    assert blocked.decision_state == "blocked"
    assert blocked.deadline_risk == "after_deadline"
    assert readiness.update_candidate_population == 30
    assert readiness.scanned_update_count == 3
    assert readiness.update_scan_budget == 100
    assert readiness.update_candidate_budget == 10
    assert readiness.candidate_selection_basis == "earliest_known_sla_then_source_order"


@pytest.mark.anyio
async def test_patch_readiness_selects_earliest_sla_from_bounded_scan(
    patch: WorkflowFixture,
) -> None:
    patch.updates.list_missing_updates.return_value = Page(
        items=[
            MissingUpdate(
                package_id=f"package-{index}",
                version_id=f"version-{index}",
                name=f"Update {index}",
                security_severity="Critical",
                approval_status="Approved",
                sla_deadline=f"2026-09-{20 - index:02d}",
            )
            for index in range(11)
        ],
        total_items=11,
    )
    patch.updates.list_affected_endpoints.side_effect = None
    patch.updates.list_affected_endpoints.return_value = Page(
        items=[UpdateAffectedEndpoint(endpoint_id="endpoint-1", endpoint_name="S1")]
    )
    readiness = await patch.service().get_patch_readiness(
        "org-1",
        ("group-1",),
        deadline="2026-09-30T12:00:00Z",
        severity="Critical",
        include_unknown=True,
    )

    patch.updates.list_missing_updates.assert_awaited_once_with(
        "org-1", severity="Critical", only_latest="Yes", limit=100
    )
    assert patch.updates.list_affected_endpoints.await_count == 10
    assert patch.updates.list_affected_endpoints.await_args_list[0].args[1] == "package-10"
    assert "package-0" not in {
        entry.args[1] for entry in patch.updates.list_affected_endpoints.await_args_list
    }
    assert readiness.scanned_update_count == 11
    assert readiness.update_candidate_population == 11
    assert readiness.partial


@pytest.mark.anyio
async def test_patch_hides_ordinary_unknown_candidates(patch: WorkflowFixture) -> None:
    service = patch.service()

    readiness = await service.get_patch_readiness(
        "org-1",
        ("group-1",),
        deadline="2026-09-01T12:00:00Z",
        severity="Critical",
        include_unknown=False,
    )
    assert [item.package_id for item in readiness.candidates] == [
        "package-ready",
        "package-blocked",
    ]


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("membership", "affected_empty", "include_unknown", "retained"),
    [
        ("complete", False, True, False),
        ("partial", False, True, True),
        ("failed", False, False, True),
        ("partial", False, False, False),
        ("failed", True, True, False),
    ],
)
async def test_patch_nonmatches_require_complete_evidence(
    workflow: WorkflowFixture,
    membership: Literal["complete", "partial", "failed"],
    affected_empty: bool,
    include_unknown: bool,
    retained: bool,
) -> None:
    if membership == "failed":
        workflow.endpoints.list_group_members.side_effect = UpstreamUnavailable("unavailable")
    else:
        workflow.endpoints.list_group_members.return_value = Page(
            items=[GroupMember(id="sampled", name="Sampled endpoint")],
            next_offset=1 if membership == "partial" else None,
        )
    workflow.updates.list_missing_updates.return_value = Page(
        items=[
            MissingUpdate(
                package_id="package-1",
                version_id="version-1",
                name="Update",
                security_severity="Critical",
                approval_status=None if membership == "failed" else "Approved",
                sla_deadline="2026-09-01T00:00:00Z",
            )
        ]
    )
    workflow.updates.list_affected_endpoints.return_value = Page(
        items=(
            []
            if affected_empty
            else [UpdateAffectedEndpoint(endpoint_id="unsampled", endpoint_name="Other endpoint")]
        )
    )
    readiness = await workflow.service().get_patch_readiness(
        "org-1",
        ("group-1",),
        deadline="2026-09-01T12:00:00Z",
        severity="Critical",
        include_unknown=include_unknown,
    )
    assert bool(readiness.candidates) == retained
    assert readiness.partial == (membership != "complete")
    assert readiness.target_count_is_lower_bound == (membership != "complete")
    if retained:
        candidate = readiness.candidates[0]
        assert candidate.target_match == candidate.decision_state == "unknown"
        assert candidate.evidence_partial and not candidate.affected_target_ids


@pytest.mark.anyio
async def test_patch_readiness_preserves_candidates_when_later_impact_source_fails(
    patch: WorkflowFixture,
) -> None:
    patch.updates.list_affected_endpoints.side_effect = [
        Page(items=[UpdateAffectedEndpoint(endpoint_id="endpoint-1", endpoint_name="S1")]),
        UpstreamUnavailable("sensitive affected-endpoint failure"),
        Page(items=[]),
    ]
    service = patch.service()
    result = await service.get_patch_readiness(
        "org-1",
        ("group-1",),
        deadline="2026-09-01T12:00:00Z",
        severity="Critical",
        include_unknown=False,
    )

    assert [candidate.package_id for candidate in result.candidates] == [
        "package-ready",
        "package-blocked",
    ]
    assert result.candidates[1].decision_state == "unknown"
    assert result.candidates[1].target_match == "unknown"
    assert result.candidates[1].evidence_partial
    assert result.partial
    assert len(result.source_failures) == 1
    assert result.source_failures[0].source == "affected_endpoints"
    assert result.source_failures[0].failure.category == "upstream_unavailable"
    assert result.source_failures[0].failure.retryable is True
    assert "package-blocked" not in result.source_failures[0].model_dump_json()
    assert "version-3" not in result.source_failures[0].model_dump_json()
    assert "sensitive" not in result.model_dump_json()


@pytest.mark.anyio
async def test_patch_late_timeout_preserves_candidates_and_current_update(
    patch: WorkflowFixture,
) -> None:
    async def affected(
        org_id: str, package_id: str, version_id: str, **_unused: object
    ) -> Page[UpdateAffectedEndpoint]:
        if package_id == "package-unknown":
            await anyio.sleep_forever()
            raise AssertionError("unreachable")
        return Page(items=[UpdateAffectedEndpoint(endpoint_id="endpoint-1", endpoint_name="S1")])

    patch.updates.list_affected_endpoints.side_effect = affected
    result = await patch.service(timeout_seconds=0.01).get_patch_readiness(
        "org-1",
        ("group-1",),
        deadline="2026-09-01T12:00:00Z",
        severity="Critical",
        include_unknown=True,
    )

    assert result.partial and result.timed_out
    assert [candidate.package_id for candidate in result.candidates] == [
        "package-ready",
        "package-blocked",
        "package-unknown",
    ]
    assert result.candidates[0].target_match == "confirmed"
    assert result.candidates[2].target_match == "unknown"
    assert result.candidates[2].evidence_partial


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("status", "kev"),
    [("Overdue", None), (None, "Yes"), ("Not_required_yet", "No")],
)
async def test_missing_vulnerability_fields_make_risk_counts_lower_bounds(
    status: RemediationStatus | None,
    kev: CisaEvidence | None,
    workflow: WorkflowFixture,
) -> None:
    workflow.vulnerabilities.list_vulnerabilities.return_value = Page(
        items=[
            VulnerabilitySummary(
                cve_id="CVE-2026-1234", remediation_status="Overdue", cisa_kev="Yes"
            ),
            VulnerabilitySummary(cve_id="CVE-2026-1235", remediation_status=status, cisa_kev=kev),
        ],
        total_items=2,
    )
    service = workflow.service()
    brief = await service.get_fleet_brief(
        ("org-1",), window_days=7, severity="Critical", include_unknown=True
    )
    section = brief.organizations[0]
    unknown = status is None or kev is None
    assert section.counts_are_lower_bounds is unknown
    assert brief.partial is unknown
    assert section.unknown_vulnerability_count == int(unknown)
    assert section.sla_risk_count == 1 + int(status in {"Overdue", "Due_soon"})
    assert section.known_exploited_count == 1 + int(kev == "Yes")
    assert section.total_vulnerability_count == section.sampled_vulnerability_count == 2


@pytest.mark.anyio
async def test_hidden_unknown_risk_remains_partial_over_mcp(workflow: WorkflowFixture) -> None:
    workflow.vulnerabilities.list_vulnerabilities.return_value = Page(
        items=[VulnerabilitySummary(cve_id="CVE-2026-1234")], total_items=1
    )
    service = workflow.service()
    settings = make_settings().model_copy(update={"allowed_org_ids": ("org-1",)})
    server = create_test_server(settings, workflow_reader=service)
    async with Client(server) as client:
        result = await client.call_tool(
            "action1_get_fleet_brief",
            {
                "org_ids": ["org-1"],
                "include_unknown": False,
            },
        )
    assert not result.is_error
    content = cast(dict[str, object], result.structured_content)
    data = cast(dict[str, object], content["data"])
    section = cast(list[dict[str, object]], data["organizations"])[0]
    assert section["sla_risk_count"] == section["known_exploited_count"] == 0
    assert section["unknown_vulnerability_count"] == 1
    assert section["counts_are_lower_bounds"] is True
    assert data["partial"] is True and content["completeness"] == "partial"
    assert any(
        "KEV" in warning and "unknown" in warning
        for warning in cast(list[str], content["warnings"])
    )


@pytest.mark.anyio
async def test_empty_fleet_is_not_mistaken_for_unknown_vulnerabilities(
    workflow: WorkflowFixture,
) -> None:
    brief = await workflow.service().get_fleet_brief(
        ("org-1",), window_days=7, severity="Critical", include_unknown=True
    )
    assert not brief.partial
    section = brief.organizations[0]
    assert not section.counts_are_lower_bounds
    assert section.unknown_vulnerability_count == 0
    assert section.total_vulnerability_count == 0
    assert section.sampled_operation_count_since_cutoff == 0


@pytest.mark.anyio
@pytest.mark.parametrize("group_ids", [["group-1"], ["valid-group", "group-1"]])
async def test_unresolved_group_cannot_produce_exact_zero_patch_scope(group_ids: list[str]) -> None:
    def respond(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.endswith("/valid-group"):
            return httpx2.Response(200, json={"id": "valid-group", "name": "Group"})
        if request.url.path.endswith("/valid-group/contents"):
            return httpx2.Response(
                200, json={"items": [{"id": "endpoint-1", "name": "Host"}], "total_items": "1"}
            )
        if request.url.path.endswith("/contents"):
            return httpx2.Response(200, json={"items": [], "total_items": "0", "next_page": ""})
        if request.url.path.endswith("/group-1"):
            return httpx2.Response(400, json={"message": "The endpoint group was not found"})
        if request.url.path.endswith("/org-1"):
            return httpx2.Response(200, json={"items": [], "total_items": "0", "next_page": ""})
        raise AssertionError("Unexpected synthetic API route")

    settings = make_settings().model_copy(update={"allowed_org_ids": ("org-1",)})
    async with make_endpoints_client(mock_api(respond)) as reader:
        async with Client(create_test_server(settings, reader)) as client:
            result = await client.call_tool(
                "action1_get_patch_readiness",
                {"group_ids": group_ids, "deadline": "2026-11-20T12:00:00Z"},
            )
    assert result.is_error
    error = cast(dict[str, object], result.structured_content)["error"]
    assert isinstance(error, dict) and error["code"] in {"not_found", "upstream_request"}


@pytest.mark.anyio
@pytest.mark.parametrize("has_more", [False, True])
async def test_historical_operation_sample_is_not_reported_as_window_activity(
    workflow: WorkflowFixture, has_more: bool
) -> None:
    workflow.automations.list_instances.return_value = Page(
        items=[
            AutomationInstanceSummary(
                kind="instance",
                id="old-failure",
                name="Old failure",
                upstream_status="Error",
                start_time="2026-08-01_00-00-00",
            ),
            AutomationInstanceSummary(
                kind="instance",
                id="old-success",
                name="Old success",
                upstream_status="Success",
                start_time="2026-08-02_00-00-00",
            ),
        ],
        total_items=9 if has_more else 2,
        next_offset=2 if has_more else None,
    )
    settings = make_settings().model_copy(update={"allowed_org_ids": ("org-1",)})
    async with Client(create_test_server(settings, workflow_reader=workflow.service())) as client:
        result = await client.call_tool(
            "action1_get_fleet_brief", {"org_ids": ["org-1"], "window_days": 7}
        )
    assert not result.is_error
    content = cast(dict[str, object], result.structured_content)
    data = cast(dict[str, object], content["data"])
    section = cast(list[dict[str, object]], data["organizations"])[0]
    assert section["total_operation_count"] == (9 if has_more else 2)
    assert section["sampled_operation_count"] == 2
    assert section["sampled_operation_count_since_cutoff"] == 0
    assert section["failed_operation_count"] == section["unknown_operation_count"] == 0
    assert section["counts_are_lower_bounds"] is has_more
    assert content["completeness"] == ("partial" if has_more else "complete")
