"""Bounded patch-decision evidence for exact endpoint-group targets."""

from collections.abc import Callable
from datetime import UTC, datetime

from action1_mcp.action1_api.contracts import ACTION1_TIMESTAMP_FORMAT
from action1_mcp.adapters.endpoints import EndpointReader
from action1_mcp.adapters.updates import UpdateReader
from action1_mcp.exceptions import UpstreamUnavailable
from action1_mcp.mcp_models.endpoints import EndpointSummary
from action1_mcp.mcp_models.updates import ApprovalStatus, MissingUpdate, SecuritySeverity
from action1_mcp.mcp_models.workflows import (
    MAX_PATCH_UPDATE_SCAN,
    MAX_PATCH_UPDATES,
    DeadlineRisk,
    DecisionState,
    PatchCandidate,
    PatchReadiness,
    PatchTargets,
    UpdateScan,
    WorkflowSourceFailure,
)
from action1_mcp.workflow_failures import source_failure

MAX_GROUP_MEMBER_SAMPLE = 100
MAX_AFFECTED_ENDPOINT_SAMPLE = 100
MAX_PATCH_ENDPOINT_IDS = 50


async def build_patch_readiness(
    org_id: str,
    group_ids: tuple[str, ...],
    *,
    endpoint_reader: EndpointReader,
    update_reader: UpdateReader,
    clock: Callable[[], datetime],
    deadline: str,
    requested_deadline: datetime,
    severity: SecuritySeverity,
    include_unknown: bool,
    checkpoint: Callable[[PatchReadiness], None] | None = None,
) -> PatchReadiness:
    """Intersect bounded update impact with exact bounded group membership."""

    def snapshot(
        *,
        target_endpoints: dict[str, EndpointSummary],
        group_partial: bool,
        candidates: list[PatchCandidate],
        candidate_partial: bool,
        source_failures: list[WorkflowSourceFailure],
        candidate_population_total: int | None = None,
        scanned_candidate_count: int = 0,
    ) -> PatchReadiness:
        return PatchReadiness(
            org_id=org_id,
            group_ids=group_ids,
            deadline=deadline,
            severity=severity,
            target_count=len(target_endpoints),
            target_lower_bound=group_partial,
            candidates=tuple(candidates),
            partial=candidate_partial,
            source_failures=tuple(source_failures),
            scan=UpdateScan(total=candidate_population_total, scanned=scanned_candidate_count),
        )

    def checkpoint_targets(
        targets: dict[str, EndpointSummary],
        partial: bool,
        failures: list[WorkflowSourceFailure],
    ) -> None:
        if checkpoint is not None:
            checkpoint(
                snapshot(
                    target_endpoints=targets,
                    group_partial=partial,
                    candidates=[],
                    candidate_partial=True,
                    source_failures=failures,
                )
            )

    target_endpoints, group_partial, source_failures = await _read_target_endpoints(
        endpoint_reader,
        org_id,
        group_ids,
        checkpoint=checkpoint_targets,
    )
    checkpoint_targets(target_endpoints, group_partial, source_failures)
    try:
        updates = await update_reader.list_missing_updates(
            org_id,
            severity=severity,
            only_latest="Yes",
            limit=MAX_PATCH_UPDATE_SCAN,
        )
    except UpstreamUnavailable as error:
        source_failures.append(source_failure("updates", error))
        return snapshot(
            target_endpoints=target_endpoints,
            group_partial=group_partial,
            candidates=[],
            candidate_partial=True,
            source_failures=source_failures,
        )
    candidates: list[PatchCandidate] = []
    selected_updates = _prioritize_updates(updates.items)[:MAX_PATCH_UPDATES]
    candidate_partial = updates.next_offset is not None
    retain_unknown = include_unknown or bool(source_failures)
    for update in selected_updates:
        effective_approval = _effective_approval(update, org_id)
        if (update.security_severity is None or effective_approval is None) and not retain_unknown:
            candidate_partial = True
            continue
        unresolved_candidate = _build_candidate(
            update,
            targets=PatchTargets(partial=True),
            effective_approval=effective_approval,
            now=clock(),
            requested_deadline=requested_deadline,
        )
        if checkpoint is not None:
            checkpoint(
                snapshot(
                    target_endpoints=target_endpoints,
                    group_partial=group_partial,
                    candidates=[*candidates, unresolved_candidate],
                    candidate_partial=True,
                    source_failures=source_failures,
                    candidate_population_total=updates.total_items,
                    scanned_candidate_count=len(updates.items),
                )
            )
        try:
            targets = await _read_impact(
                update,
                org_id=org_id,
                target_endpoints=target_endpoints,
                group_partial=group_partial,
                update_reader=update_reader,
            )
        except UpstreamUnavailable as error:
            source_failures.append(
                source_failure(
                    "affected_endpoints",
                    error,
                )
            )
            candidates.append(unresolved_candidate)
            continue
        if targets is not None:
            if targets.match == "unknown" and not retain_unknown:
                candidate_partial = True
                continue
            candidates.append(
                _build_candidate(
                    update,
                    targets=targets,
                    effective_approval=effective_approval,
                    now=clock(),
                    requested_deadline=requested_deadline,
                )
            )
            if checkpoint is not None:
                checkpoint(
                    snapshot(
                        target_endpoints=target_endpoints,
                        group_partial=group_partial,
                        candidates=candidates,
                        candidate_partial=candidate_partial,
                        source_failures=source_failures,
                        candidate_population_total=updates.total_items,
                        scanned_candidate_count=len(updates.items),
                    )
                )
    return snapshot(
        target_endpoints=target_endpoints,
        group_partial=group_partial,
        candidates=candidates,
        candidate_partial=candidate_partial,
        source_failures=source_failures,
        candidate_population_total=updates.total_items,
        scanned_candidate_count=len(updates.items),
    )


async def _read_target_endpoints(
    endpoint_reader: EndpointReader,
    org_id: str,
    group_ids: tuple[str, ...],
    *,
    checkpoint: Callable[[dict[str, EndpointSummary], bool, list[WorkflowSourceFailure]], None]
    | None = None,
) -> tuple[dict[str, EndpointSummary], bool, list[WorkflowSourceFailure]]:
    target_endpoints: dict[str, EndpointSummary] = {}
    partial = False
    source_failures: list[WorkflowSourceFailure] = []
    for group_id in group_ids:
        try:
            page = await endpoint_reader.list_group_members(
                org_id,
                group_id,
                limit=MAX_GROUP_MEMBER_SAMPLE,
            )
        except UpstreamUnavailable as error:
            partial = True
            source_failures.append(source_failure("group_members", error))
            if checkpoint is not None:
                checkpoint(target_endpoints, True, source_failures)
            continue
        partial = (
            partial or page.next_offset is not None or len(page.items) > MAX_GROUP_MEMBER_SAMPLE
        )
        for endpoint in page.items[:MAX_GROUP_MEMBER_SAMPLE]:
            target_endpoints[endpoint.id] = endpoint
        if checkpoint is not None:
            checkpoint(target_endpoints, True, source_failures)
    return target_endpoints, partial, source_failures


async def _read_impact(
    update: MissingUpdate,
    *,
    org_id: str,
    target_endpoints: dict[str, EndpointSummary],
    group_partial: bool,
    update_reader: UpdateReader,
) -> PatchTargets | None:
    affected = await update_reader.list_affected_endpoints(
        org_id,
        update.package_id,
        update.version_id,
        limit=MAX_AFFECTED_ENDPOINT_SAMPLE,
    )
    affected_items = affected.items[:MAX_AFFECTED_ENDPOINT_SAMPLE]
    affected_target_ids = [
        item.endpoint_id for item in affected_items if item.endpoint_id in target_endpoints
    ]
    impact_partial = (
        affected.next_offset is not None or len(affected.items) > MAX_AFFECTED_ENDPOINT_SAMPLE
    )
    if not affected_target_ids and (
        (not group_partial and not impact_partial)
        or (not affected_items and not impact_partial)
        or (not target_endpoints and not group_partial)
    ):
        return None
    selected_endpoints = [target_endpoints[endpoint_id] for endpoint_id in affected_target_ids]
    return PatchTargets(
        affected_ids=_bounded_ids(affected_target_ids),
        offline_ids=_bounded_ids(
            [item.id for item in selected_endpoints if item.status == "Disconnected"]
        ),
        server_ids=_bounded_ids(
            [
                item.id
                for item in selected_endpoints
                if item.operating_system is not None
                and "server" in item.operating_system.casefold()
            ]
        ),
        reboot_ids=_bounded_ids(
            [item.id for item in selected_endpoints if item.reboot_required == "Yes"]
        ),
        unknown_ids=_bounded_ids(
            [item.id for item in selected_endpoints if item.has_unknown_status]
        ),
        partial=group_partial
        or impact_partial
        or len(affected_target_ids) > MAX_PATCH_ENDPOINT_IDS,
    )


def _effective_approval(update: MissingUpdate, org_id: str) -> ApprovalStatus | None:
    for approval in update.scoped_approvals:
        if approval.type == "Organization" and approval.organization_id == org_id:
            return approval.status
    for approval in update.scoped_approvals:
        if approval.type == "Enterprise":
            return approval.status
    return update.approval_status


def _build_candidate(
    update: MissingUpdate,
    *,
    targets: PatchTargets,
    effective_approval: ApprovalStatus | None,
    now: datetime,
    requested_deadline: datetime,
) -> PatchCandidate:
    return PatchCandidate(
        package_id=update.package_id,
        version_id=update.version_id,
        name=update.name,
        version=update.version,
        decision_state=(
            _decision_state(approval=effective_approval, severity=update.security_severity)
            if targets.match == "confirmed"
            else "unknown"
        ),
        targets=targets,
        security_severity=update.security_severity,
        effective_approval=effective_approval,
        deadline_risk=_deadline_risk(
            update.sla_deadline,
            now=now,
            requested_deadline=requested_deadline,
        ),
        sla_deadline=update.sla_deadline,
        reboot_needed=update.reboot_needed,
        cves=update.cves,
    )


def _decision_state(
    *,
    approval: ApprovalStatus | None,
    severity: SecuritySeverity | None,
) -> DecisionState:
    if approval is None or severity is None:
        return "unknown"
    if approval == "Declined":
        return "blocked"
    if approval == "Approved":
        return "ready"
    return "review"


def _deadline_risk(
    sla_deadline: str | None,
    *,
    now: datetime,
    requested_deadline: datetime,
) -> DeadlineRisk:
    parsed_deadline = _parse_optional_deadline(sla_deadline)
    if parsed_deadline is None:
        return "unknown"
    if parsed_deadline < now:
        return "overdue"
    if parsed_deadline <= requested_deadline:
        return "due_by_deadline"
    return "after_deadline"


def _parse_optional_deadline(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        if "T" in value:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
            return parsed.astimezone(UTC)
        try:
            return datetime.fromisoformat(value).replace(tzinfo=UTC)
        except ValueError:
            return datetime.strptime(value, ACTION1_TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return None


def _prioritize_updates(updates: list[MissingUpdate]) -> list[MissingUpdate]:
    """Put parseable SLA deadlines first and preserve source order for equal/unknown values."""
    return sorted(
        updates,
        key=lambda update: (
            _parse_optional_deadline(update.sla_deadline) is None,
            _parse_optional_deadline(update.sla_deadline) or datetime.max.replace(tzinfo=UTC),
        ),
    )


def _bounded_ids(values: list[str]) -> tuple[str, ...]:
    return tuple(values[:MAX_PATCH_ENDPOINT_IDS])
