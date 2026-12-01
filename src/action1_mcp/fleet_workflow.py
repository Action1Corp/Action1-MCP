"""Bounded organization-by-organization fleet evidence aggregation."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from action1_mcp.action1_api.contracts import ACTION1_TIMESTAMP_FORMAT
from action1_mcp.adapters.automations import AutomationReader
from action1_mcp.adapters.endpoints import EndpointReader
from action1_mcp.adapters.vulnerabilities import VulnerabilityReader
from action1_mcp.exceptions import UpstreamUnavailable
from action1_mcp.mcp_models.automations import AutomationInstanceSummary
from action1_mcp.mcp_models.endpoints import EndpointSummary
from action1_mcp.mcp_models.vulnerabilities import VulnerabilitySeverityFilter, VulnerabilitySummary
from action1_mcp.mcp_models.workflows import (
    FleetOrganizationBrief,
    WorkflowSourceFailure,
)
from action1_mcp.pagination import Page
from action1_mcp.workflow_failures import source_failure

MAX_ENDPOINT_SAMPLE = 100
MAX_VULNERABILITY_SAMPLE = 50
MAX_AUTOMATION_SAMPLE = 50
MAX_EXCEPTION_IDS = 20


async def build_organization_brief(
    org_id: str,
    *,
    endpoint_reader: EndpointReader,
    vulnerability_reader: VulnerabilityReader,
    automation_reader: AutomationReader,
    clock: Callable[[], datetime],
    window_days: int,
    severity: VulnerabilitySeverityFilter,
    include_unknown: bool,
    checkpoint: Callable[[FleetOrganizationBrief], None] | None = None,
) -> FleetOrganizationBrief:
    """Read each bounded source once and retain explicit missing evidence."""
    source_failures: list[WorkflowSourceFailure] = []
    endpoints = Page[EndpointSummary](items=[])
    vulnerabilities = Page[VulnerabilitySummary](items=[])
    operations = Page[AutomationInstanceSummary](items=[])
    try:
        endpoints = await endpoint_reader.list_endpoints(org_id, limit=MAX_ENDPOINT_SAMPLE)
    except UpstreamUnavailable as error:
        source_failures.append(source_failure("endpoints", error))
    _checkpoint(
        checkpoint,
        _compose_brief(
            org_id,
            endpoints,
            vulnerabilities,
            operations,
            clock=clock,
            window_days=window_days,
            include_unknown=include_unknown,
            source_failures=source_failures,
            force_partial=True,
        ),
    )
    try:
        vulnerabilities = await vulnerability_reader.list_vulnerabilities(
            org_id,
            severity=severity,
            limit=MAX_VULNERABILITY_SAMPLE,
        )
    except UpstreamUnavailable as error:
        source_failures.append(source_failure("vulnerabilities", error))
    _checkpoint(
        checkpoint,
        _compose_brief(
            org_id,
            endpoints,
            vulnerabilities,
            operations,
            clock=clock,
            window_days=window_days,
            include_unknown=include_unknown,
            source_failures=source_failures,
            force_partial=True,
        ),
    )
    try:
        operations = await automation_reader.list_instances(
            org_id,
            limit=MAX_AUTOMATION_SAMPLE,
        )
    except UpstreamUnavailable as error:
        source_failures.append(source_failure("automations", error))
    return _compose_brief(
        org_id,
        endpoints,
        vulnerabilities,
        operations,
        clock=clock,
        window_days=window_days,
        include_unknown=include_unknown,
        source_failures=source_failures,
        force_partial=False,
    )


def _compose_brief(
    org_id: str,
    endpoints: Page[EndpointSummary],
    vulnerabilities: Page[VulnerabilitySummary],
    operations: Page[AutomationInstanceSummary],
    *,
    clock: Callable[[], datetime],
    window_days: int,
    include_unknown: bool,
    source_failures: list[WorkflowSourceFailure],
    force_partial: bool,
) -> FleetOrganizationBrief:
    """Compose a stable snapshot from every source completed so far."""
    endpoint_items = endpoints.items[:MAX_ENDPOINT_SAMPLE]
    vulnerability_items = vulnerabilities.items[:MAX_VULNERABILITY_SAMPLE]
    operation_items = operations.items[:MAX_AUTOMATION_SAMPLE]
    endpoint_groups = _classify_endpoints(endpoint_items)
    operation_groups, operations_since_cutoff = _classify_operations(
        operation_items,
        cutoff=clock() - timedelta(days=window_days),
    )
    known_exploited = [item.cve_id for item in vulnerability_items if item.cisa_kev == "Yes"]
    sla_risk = [
        item.cve_id
        for item in vulnerability_items
        if item.remediation_status in {"Overdue", "Due_soon"}
    ]
    unknown_vulnerability_count = sum(
        item.remediation_status is None or item.cisa_kev is None for item in vulnerability_items
    )
    unknown_operation_ids = operation_groups["unknown"] if include_unknown else []
    unknown_endpoint_ids = endpoint_groups["unknown"] if include_unknown else []
    all_id_groups = [
        *endpoint_groups.values(),
        known_exploited,
        sla_risk,
        *operation_groups.values(),
    ]
    id_cap_hit = any(len(values) > MAX_EXCEPTION_IDS for values in all_id_groups)
    source_partial = (
        force_partial
        or any(page.next_offset is not None for page in (endpoints, vulnerabilities, operations))
        or any(item.nested_evidence_partial for item in vulnerability_items)
    )
    source_partial = source_partial or any(
        len(page.items) > maximum
        for page, maximum in (
            (endpoints, MAX_ENDPOINT_SAMPLE),
            (vulnerabilities, MAX_VULNERABILITY_SAMPLE),
            (operations, MAX_AUTOMATION_SAMPLE),
        )
    )
    return FleetOrganizationBrief(
        org_id=org_id,
        total_endpoint_count=endpoints.total_items,
        total_vulnerability_count=vulnerabilities.total_items,
        total_operation_count=operations.total_items,
        sampled_endpoint_count=len(endpoint_items),
        sampled_vulnerability_count=len(vulnerability_items),
        sampled_operation_count=len(operation_items),
        sampled_operation_count_since_cutoff=(
            None
            if force_partial or any(failure.source == "automations" for failure in source_failures)
            else operations_since_cutoff
        ),
        disconnected_count=len(endpoint_groups["disconnected"]),
        stale_count=len(endpoint_groups["stale"]),
        reboot_required_count=len(endpoint_groups["reboot"]),
        unknown_endpoint_count=len(endpoint_groups["unknown"]),
        severity_filtered_vulnerability_count=len(vulnerability_items),
        unknown_vulnerability_count=unknown_vulnerability_count,
        known_exploited_count=len(known_exploited),
        sla_risk_count=len(sla_risk),
        failed_operation_count=len(operation_groups["failed"]),
        pending_operation_count=len(operation_groups["pending"]),
        unknown_operation_count=len(operation_groups["unknown"]),
        counts_are_lower_bounds=source_partial or id_cap_hit,
        source_failures=tuple(source_failures),
        disconnected_endpoint_ids=_bounded_ids(endpoint_groups["disconnected"]),
        stale_endpoint_ids=_bounded_ids(endpoint_groups["stale"]),
        reboot_endpoint_ids=_bounded_ids(endpoint_groups["reboot"]),
        unknown_endpoint_ids=_bounded_ids(unknown_endpoint_ids),
        known_exploited_cve_ids=_bounded_ids(known_exploited),
        sla_risk_cve_ids=_bounded_ids(sla_risk),
        failed_operation_ids=_bounded_ids(operation_groups["failed"]),
        pending_operation_ids=_bounded_ids(operation_groups["pending"]),
        unknown_operation_ids=_bounded_ids(unknown_operation_ids),
    )


def _checkpoint(
    callback: Callable[[FleetOrganizationBrief], None] | None,
    value: FleetOrganizationBrief,
) -> None:
    if callback is not None:
        callback(value)


def _classify_endpoints(endpoints: list[EndpointSummary]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {
        key: [] for key in ("disconnected", "stale", "reboot", "unknown")
    }
    for endpoint in endpoints:
        if endpoint.status == "Disconnected":
            groups["disconnected"].append(endpoint.id)
        if endpoint.online_status in {"WARNING", "ERROR"}:
            groups["stale"].append(endpoint.id)
        if endpoint.reboot_required == "Yes":
            groups["reboot"].append(endpoint.id)
        if endpoint.status is None or endpoint.online_status is None:
            groups["unknown"].append(endpoint.id)
    return groups


def _classify_operations(
    operations: list[AutomationInstanceSummary],
    *,
    cutoff: datetime,
) -> tuple[dict[str, list[str]], int]:
    groups: dict[str, list[str]] = {key: [] for key in ("failed", "pending", "unknown")}
    since_cutoff_count = 0
    for operation in operations:
        timestamp = _parse_action1_timestamp(operation.start_time)
        if timestamp is None:
            groups["unknown"].append(operation.id)
            continue
        if timestamp < cutoff:
            continue
        since_cutoff_count += 1
        if operation.upstream_status in {"Error", "Stopped"}:
            groups["failed"].append(operation.id)
        elif operation.upstream_status in {"Pending", "Running"}:
            groups["pending"].append(operation.id)
        elif operation.upstream_status not in {"Success"}:
            groups["unknown"].append(operation.id)
    return groups, since_cutoff_count


def _parse_action1_timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.strptime(value, ACTION1_TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return None


def _bounded_ids(values: list[str]) -> tuple[str, ...]:
    return tuple(values[:MAX_EXCEPTION_IDS])
