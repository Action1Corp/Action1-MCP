"""Duration-bounded coordination of read-only operational workflows."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

import anyio

from action1_mcp.adapters.automations import AutomationReader
from action1_mcp.adapters.endpoints import EndpointReader
from action1_mcp.adapters.updates import UpdateReader
from action1_mcp.adapters.vulnerabilities import VulnerabilityReader
from action1_mcp.fleet_workflow import build_organization_brief
from action1_mcp.mcp_models.updates import SecuritySeverity
from action1_mcp.mcp_models.vulnerabilities import VulnerabilitySeverityFilter
from action1_mcp.mcp_models.workflows import (
    FleetBrief,
    FleetOrganizationBrief,
    PatchReadiness,
)
from action1_mcp.patch_workflow import build_patch_readiness

MAX_WORKFLOW_ORGANIZATIONS = 5
MAX_PATCH_GROUPS = 5
MAX_FLEET_WINDOW_DAYS = 31
DEFAULT_WORKFLOW_TIMEOUT_SECONDS = 20.0


class OperationalWorkflowReader(Protocol):
    """Workflow operations consumed by MCP workflow tools."""

    async def get_fleet_brief(
        self,
        org_ids: tuple[str, ...],
        *,
        window_days: int,
        severity: VulnerabilitySeverityFilter,
        include_unknown: bool,
    ) -> FleetBrief: ...

    async def get_patch_readiness(
        self,
        org_id: str,
        group_ids: tuple[str, ...],
        *,
        deadline: str,
        severity: SecuritySeverity,
        include_unknown: bool,
    ) -> PatchReadiness: ...


class OperationalWorkflowService:
    """Apply one total duration budget around bounded feature compositions."""

    def __init__(
        self,
        endpoint_reader: EndpointReader,
        vulnerability_reader: VulnerabilityReader,
        update_reader: UpdateReader,
        automation_reader: AutomationReader,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        timeout_seconds: float = DEFAULT_WORKFLOW_TIMEOUT_SECONDS,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("workflow timeout must be positive")
        self._endpoint_reader = endpoint_reader
        self._vulnerability_reader = vulnerability_reader
        self._update_reader = update_reader
        self._automation_reader = automation_reader
        self._clock = clock
        self._timeout_seconds = timeout_seconds

    async def get_fleet_brief(
        self,
        org_ids: tuple[str, ...],
        *,
        window_days: int,
        severity: VulnerabilitySeverityFilter,
        include_unknown: bool,
    ) -> FleetBrief:
        """Build one bounded exception brief per organization."""
        validate_organization_list(org_ids)
        if not 1 <= window_days <= MAX_FLEET_WINDOW_DAYS:
            raise ValueError(f"window_days must be between 1 and {MAX_FLEET_WINDOW_DAYS}")
        results: list[FleetOrganizationBrief] = []
        current_result: FleetOrganizationBrief | None = None

        def save_current(value: FleetOrganizationBrief) -> None:
            nonlocal current_result
            current_result = value

        with anyio.move_on_after(self._timeout_seconds) as timeout_scope:
            for org_id in org_ids:
                current_result = FleetOrganizationBrief(
                    org_id=org_id,
                    counts_are_lower_bounds=True,
                )
                completed = await build_organization_brief(
                    org_id,
                    endpoint_reader=self._endpoint_reader,
                    vulnerability_reader=self._vulnerability_reader,
                    automation_reader=self._automation_reader,
                    clock=self._clock,
                    window_days=window_days,
                    severity=severity,
                    include_unknown=include_unknown,
                    checkpoint=save_current,
                )
                results.append(completed)
                current_result = None
        timed_out = timeout_scope.cancel_called
        if timed_out:
            if current_result is not None:
                results.append(
                    FleetOrganizationBrief.model_validate(
                        current_result.model_dump() | {"timed_out": True}
                    )
                )
            for org_id in org_ids[len(results) :]:
                results.append(
                    FleetOrganizationBrief(
                        org_id=org_id,
                        timed_out=True,
                    )
                )
        return FleetBrief(
            window_days=window_days,
            severity=severity,
            organizations=tuple(results),
            timed_out=timed_out,
        )

    async def get_patch_readiness(
        self,
        org_id: str,
        group_ids: tuple[str, ...],
        *,
        deadline: str,
        severity: SecuritySeverity,
        include_unknown: bool,
    ) -> PatchReadiness:
        """Build bounded patch-decision evidence for exact group members."""
        normalized_groups = validate_group_ids(group_ids)
        requested_deadline = parse_aware_deadline(deadline)
        result = PatchReadiness(
            org_id=org_id,
            group_ids=normalized_groups,
            deadline=deadline,
            severity=severity,
            target_count_is_lower_bound=True,
        )

        def save_current(value: PatchReadiness) -> None:
            nonlocal result
            result = value

        with anyio.move_on_after(self._timeout_seconds) as timeout_scope:
            result = await build_patch_readiness(
                org_id,
                normalized_groups,
                endpoint_reader=self._endpoint_reader,
                update_reader=self._update_reader,
                clock=self._clock,
                deadline=deadline,
                requested_deadline=requested_deadline,
                severity=severity,
                include_unknown=include_unknown,
                checkpoint=save_current,
            )
        if timeout_scope.cancel_called:
            return PatchReadiness.model_validate(result.model_dump() | {"timed_out": True})
        return result


def parse_aware_deadline(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("deadline must be an ISO 8601 timestamp with timezone") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("deadline must be an ISO 8601 timestamp with timezone")
    return parsed.astimezone(UTC)


def validate_organization_list(org_ids: tuple[str, ...]) -> None:
    if not 1 <= len(org_ids) <= MAX_WORKFLOW_ORGANIZATIONS:
        raise ValueError(f"org_ids must contain between 1 and {MAX_WORKFLOW_ORGANIZATIONS} values")
    if any(not org_id.strip() for org_id in org_ids):
        raise ValueError("org_ids must not contain blank values")
    if len(set(org_ids)) != len(org_ids):
        raise ValueError("org_ids must not contain duplicates")


def validate_group_ids(group_ids: tuple[str, ...]) -> tuple[str, ...]:
    if not 1 <= len(group_ids) <= MAX_PATCH_GROUPS:
        raise ValueError(f"group_ids must contain between 1 and {MAX_PATCH_GROUPS} values")
    normalized = tuple(group_id.strip() for group_id in group_ids)
    if any(not group_id for group_id in normalized):
        raise ValueError("group_ids must not contain blank values")
    if len(set(normalized)) != len(normalized):
        raise ValueError("group_ids must not contain duplicates")
    return normalized
