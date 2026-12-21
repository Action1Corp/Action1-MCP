"""Bounded organization-by-organization fleet evidence aggregation."""

from collections.abc import Callable
from datetime import datetime, timedelta

from action1_mcp.adapters.automations import AutomationReader, parse_start_time
from action1_mcp.adapters.endpoints import EndpointReader
from action1_mcp.adapters.vulnerabilities import VulnerabilityReader
from action1_mcp.exceptions import UpstreamUnavailable
from action1_mcp.mcp_models.automations import AutomationInstanceSummary
from action1_mcp.mcp_models.endpoints import EndpointSummary
from action1_mcp.mcp_models.vulnerabilities import VulnerabilitySeverityFilter
from action1_mcp.mcp_models.workflows import (
    Finding,
    FleetEndpoints,
    FleetOrganizationBrief,
    FleetRuns,
    FleetVulnerabilities,
    WorkflowSourceFailure,
)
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
    failures: list[WorkflowSourceFailure] = []
    endpoints: FleetEndpoints | None = None
    vulnerabilities: FleetVulnerabilities | None = None
    runs: FleetRuns | None = None
    capped = False

    def snapshot() -> FleetOrganizationBrief:
        return FleetOrganizationBrief(
            org_id=org_id,
            endpoints=endpoints,
            vulnerabilities=vulnerabilities,
            runs=runs,
            lower_bounds=capped,
            source_failures=tuple(failures),
        )

    def finding(ids: list[str], *, visible: bool = True) -> Finding:
        nonlocal capped
        capped |= len(ids) > MAX_EXCEPTION_IDS
        return Finding(count=len(ids), ids=tuple(ids[:MAX_EXCEPTION_IDS]) if visible else ())

    try:
        hosts = await endpoint_reader.list_endpoints(org_id, limit=MAX_ENDPOINT_SAMPLE)
        devices = hosts.items[:MAX_ENDPOINT_SAMPLE]
        capped |= hosts.next_offset is not None or len(hosts.items) > len(devices)
        groups = _classify_endpoints(devices)
        endpoints = FleetEndpoints(
            total=hosts.total_items,
            sampled=len(devices),
            disconnected=finding(groups["disconnected"]),
            stale=finding(groups["stale"]),
            reboot=finding(groups["reboot"]),
            unknown=finding(groups["unknown"], visible=include_unknown),
        )
    except UpstreamUnavailable as error:
        failures.append(source_failure("endpoints", error))
    if checkpoint is not None:
        checkpoint(snapshot())

    try:
        page = await vulnerability_reader.list_vulnerabilities(
            org_id, severity=severity, limit=MAX_VULNERABILITY_SAMPLE
        )
        rows = page.items[:MAX_VULNERABILITY_SAMPLE]
        capped |= (
            page.next_offset is not None
            or len(page.items) > len(rows)
            or any(row.nested_evidence_partial for row in rows)
        )
        vulnerabilities = FleetVulnerabilities(
            severity=severity,
            total=page.total_items,
            sampled=len(rows),
            known_exploited=finding([row.cve_id for row in rows if row.cisa_kev == "Yes"]),
            sla_risk=finding(
                [row.cve_id for row in rows if row.remediation_status in {"Overdue", "Due_soon"}]
            ),
            unknown=sum(row.remediation_status is None or row.cisa_kev is None for row in rows),
        )
    except UpstreamUnavailable as error:
        failures.append(source_failure("vulnerabilities", error))
    if checkpoint is not None:
        checkpoint(snapshot())

    try:
        history = await automation_reader.list_instances(org_id, limit=MAX_AUTOMATION_SAMPLE)
        instances = history.items[:MAX_AUTOMATION_SAMPLE]
        capped |= history.next_offset is not None or len(history.items) > len(instances)
        outcomes, recent = _classify_operations(
            instances, cutoff=clock() - timedelta(days=window_days)
        )
        runs = FleetRuns(
            total=history.total_items,
            sampled=len(instances),
            since_cutoff=recent,
            failed=finding(outcomes["failed"]),
            pending=finding(outcomes["pending"]),
            unknown=finding(outcomes["unknown"], visible=include_unknown),
        )
    except UpstreamUnavailable as error:
        failures.append(source_failure("automations", error))
    return snapshot()


def _classify_endpoints(endpoints: list[EndpointSummary]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {
        key: [] for key in ("disconnected", "stale", "reboot", "unknown")
    }
    for endpoint in endpoints:
        if endpoint.status == "Disconnected":
            groups["disconnected"].append(endpoint.id)
        if endpoint.freshness == "stale":
            groups["stale"].append(endpoint.id)
        if endpoint.reboot_required == "Yes":
            groups["reboot"].append(endpoint.id)
        if endpoint.has_unknown_status:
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
        timestamp = parse_start_time(operation.start_time)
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
