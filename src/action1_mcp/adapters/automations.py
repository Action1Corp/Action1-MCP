"""Adapt Action1 automation definition, instance, and endpoint-result reads."""

from datetime import UTC, datetime
from typing import Protocol
from urllib.parse import unquote

from action1_mcp.action1_api.contracts import ACTION1_TIMESTAMP_FORMAT
from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import ApiDeploymentStatus as _DeploymentStatusRow
from action1_mcp.action1_api.generated.models import (
    ApiDeploymentStatusesQuery,
    ApiEndpointResultsQuery,
    ApiEndpointStepsQuery,
    ApiInstancesQuery,
    ApiSchedulesQuery,
)
from action1_mcp.action1_api.generated.models import ApiEndpointResult as _EndpointResultRow
from action1_mcp.action1_api.generated.models import ApiEndpointStep as _EndpointDetailRow
from action1_mcp.action1_api.generated.models import ApiInstance as _InstanceRow
from action1_mcp.action1_api.generated.models import ApiSchedule as _ScheduleRow
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.references import validated_action1_reference_path
from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.limits import (
    DEFAULT_PAGE_LIMIT,
    MAX_DEFINITION_COLLECTION_BYTES,
    page_budget,
    page_item_size,
    validate_page_limit,
)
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
    AutomationStatus,
    AutomationTarget,
    FailureCategory,
    OperationState,
    OperationStatus,
)
from action1_mcp.pagination import (
    Page,
    Snapshot,
    bounded_prefix,
    project_page,
    project_snapshot,
)

MAX_STATUS_TEXT_LENGTH = 4_000
MAX_AUTOMATION_ACTIONS = 50
MAX_AUTOMATION_TARGETS = 50
MAX_AUTOMATION_DETAILS = 100
MAX_DEPLOYMENT_STATUSES = 100


class AutomationReader(Protocol):
    """Narrow automation reads consumed by MCP automation tools."""

    async def list_schedules(
        self,
        org_id: str,
        *,
        query: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AutomationScheduleSummary]: ...

    async def list_instances(
        self,
        org_id: str,
        *,
        query: str | None = None,
        endpoint_id: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AutomationInstanceSummary]: ...

    async def get_automation_definition(
        self,
        org_id: str,
        automation_id: str,
    ) -> AutomationDefinition: ...

    async def get_endpoint_details(
        self,
        org_id: str,
        instance_id: str,
        endpoint_id: str,
    ) -> AutomationEndpointDetails: ...

    async def get_deployment_statuses(
        self,
        org_id: str,
        automation_id: str,
    ) -> Snapshot[AutomationDeploymentEvidence]: ...

    async def list_endpoint_results(
        self,
        org_id: str,
        instance_id: str,
        *,
        status: AutomationStatus | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AutomationEndpointResult]: ...

    async def get_operation_status(
        self,
        org_id: str,
        operation_id: str,
    ) -> OperationStatus: ...


class AutomationAdapter:
    """Read automation schedules, instances, and endpoint outcomes."""

    def __init__(self, transport: Action1Transport) -> None:
        self._transport = transport

    async def list_schedules(
        self,
        org_id: str,
        *,
        query: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AutomationScheduleSummary]:
        """Read one bounded schedule page."""
        validate_page_limit(limit)
        page = await operations.schedules(
            self._transport,
            org_id=org_id,
            query=ApiSchedulesQuery.model_validate(
                {"from": offset, "limit": limit, "filter": _normalize_optional_text(query, "query")}
            ),
        )
        return project_page(
            page,
            (
                _to_schedule_summary(item, org_id, self._transport.api_base_url)
                for item in page.items
            ),
            offset=offset,
            limit=limit,
            max_bytes=page_budget(org_id),
        )

    async def list_instances(
        self,
        org_id: str,
        *,
        query: str | None = None,
        endpoint_id: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AutomationInstanceSummary]:
        """Read one bounded execution page with an optional exact endpoint filter."""
        validate_page_limit(limit)
        page = await operations.instances(
            self._transport,
            org_id=org_id,
            query=ApiInstancesQuery.model_validate(
                {
                    "from": offset,
                    "limit": limit,
                    "filter": _normalize_optional_text(query, "query"),
                    "endpoint_id": _normalize_optional_text(endpoint_id, "endpoint_id"),
                }
            ),
        )
        return project_page(
            page,
            (
                _to_instance_summary(item, org_id, self._transport.api_base_url)
                for item in page.items
            ),
            offset=offset,
            limit=limit,
            max_bytes=page_budget(org_id),
        )

    async def get_automation_definition(
        self,
        org_id: str,
        automation_id: str,
    ) -> AutomationDefinition:
        """Read one exact schedule's bounded definition metadata."""
        normalized_id = _normalize_required_id(automation_id)
        schedule = await operations.schedule(
            self._transport,
            org_id=org_id,
            automation_id=normalized_id,
        )
        if schedule.id != normalized_id:
            raise InvalidUpstreamResponse("Action1 automation ID does not match the request")
        return _to_automation_definition(schedule, org_id, self._transport.api_base_url)

    async def get_endpoint_details(
        self,
        org_id: str,
        instance_id: str,
        endpoint_id: str,
    ) -> AutomationEndpointDetails:
        """Read bounded sanitized action steps for one instance endpoint."""
        normalized_instance = _normalize_required_id(instance_id)
        normalized_endpoint = _normalize_required_id(endpoint_id)
        page = await operations.endpoint_steps(
            self._transport,
            org_id=org_id,
            instance_id=normalized_instance,
            endpoint_id=normalized_endpoint,
            query=ApiEndpointStepsQuery.model_validate(
                {"from": 0, "limit": MAX_AUTOMATION_DETAILS}
            ),
        )
        snapshot = project_snapshot(
            page,
            (_to_endpoint_step(item) for item in page.items),
            lambda steps: AutomationEndpointDetails(
                instance_id=normalized_instance,
                endpoint_id=normalized_endpoint,
                steps=tuple(steps.items),
                partial=steps.next_offset is not None,
            ),
            org_id=org_id,
            offset=0,
            limit=MAX_AUTOMATION_DETAILS,
        )
        return snapshot.data

    async def get_deployment_statuses(
        self,
        org_id: str,
        automation_id: str,
    ) -> Snapshot[AutomationDeploymentEvidence]:
        """Read bounded aggregate deployment statistics for one exact schedule."""
        normalized_id = _normalize_required_id(automation_id)
        page = await operations.deployment_statuses(
            self._transport,
            org_id=org_id,
            automation_id=normalized_id,
            query=ApiDeploymentStatusesQuery.model_validate(
                {"from": 0, "limit": MAX_DEPLOYMENT_STATUSES}
            ),
        )
        return project_snapshot(
            page,
            (_to_deployment_status(item) for item in page.items),
            lambda statuses: AutomationDeploymentEvidence(
                automation_id=normalized_id,
                statuses=tuple(statuses.items),
                partial=statuses.next_offset is not None,
            ),
            org_id=org_id,
            offset=0,
            limit=MAX_DEPLOYMENT_STATUSES,
        )

    async def list_endpoint_results(
        self,
        org_id: str,
        instance_id: str,
        *,
        status: AutomationStatus | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AutomationEndpointResult]:
        """Read one bounded endpoint-result page for an exact instance."""
        validate_page_limit(limit)
        page = await operations.endpoint_results(
            self._transport,
            org_id=org_id,
            instance_id=_normalize_required_id(instance_id),
            query=ApiEndpointResultsQuery.model_validate(
                {
                    "from": offset,
                    "limit": limit,
                    **({"last_status": status} if status is not None else {}),
                }
            ),
        )
        return project_page(
            page,
            (_to_endpoint_result(item) for item in page.items),
            offset=offset,
            limit=limit,
            max_bytes=page_budget(org_id),
        )

    async def get_operation_status(
        self,
        org_id: str,
        operation_id: str,
    ) -> OperationStatus:
        """Read one exact automation instance as operation status."""
        normalized_id = _normalize_required_id(operation_id)
        instance = await operations.instance(
            self._transport, org_id=org_id, automation_id=normalized_id
        )
        if instance.id != normalized_id:
            raise InvalidUpstreamResponse("Action1 operation ID does not match the request")
        return OperationStatus(
            operation_id=instance.id,
            name=instance.name,
            upstream_status=instance.status,
            state=_map_state(instance.status, None),
            start_time=instance.start_time,
            end_time=instance.end_time,
            percent_completed=_parse_percent(instance.percent_completed),
        )


def _to_schedule_summary(
    item: _ScheduleRow, org_id: str, api_base_url: str
) -> AutomationScheduleSummary:
    return AutomationScheduleSummary(
        id=item.id,
        name=item.name,
        last_run=item.last_run,
        next_run=item.next_run,
        last_instance_id=(
            _extract_reference_id(item.last_instance, "instance", org_id, api_base_url)
            if item.last_instance
            else None
        ),
    )


def _to_automation_definition(
    item: _ScheduleRow, org_id: str, api_base_url: str
) -> AutomationDefinition:
    summary = _to_schedule_summary(item, org_id, api_base_url)

    def assemble(
        actions: list[AutomationActionSummary],
        targets: list[AutomationTarget],
    ) -> AutomationDefinition:
        return AutomationDefinition(
            automation_id=item.id,
            name=item.name,
            retry_minutes=_parse_optional_nonnegative_int(item.retry_minutes),
            settings=item.settings,
            settings_timezone=item.settings_timezone,
            last_run=item.last_run,
            next_run=item.next_run,
            last_instance_id=summary.last_instance_id,
            actions=tuple(actions),
            targets=tuple(targets),
            actions_partial=len(actions) < len(item.actions or ()),
            targets_partial=len(targets) < len(item.endpoints or ()),
        )

    available = page_budget(org_id, assemble([], []))
    actions, _ = bounded_prefix(
        (
            AutomationActionSummary(
                action_id=action.id, name=action.name, template_id=action.template_id
            )
            for action in (item.actions or ())[:MAX_AUTOMATION_ACTIONS]
        ),
        max_bytes=min(available, MAX_DEFINITION_COLLECTION_BYTES),
    )
    targets, _ = bounded_prefix(
        (
            AutomationTarget(target_id=target.id, target_type=target.type)
            for target in (item.endpoints or ())[:MAX_AUTOMATION_TARGETS]
        ),
        max_bytes=min(available - page_item_size(actions), MAX_DEFINITION_COLLECTION_BYTES),
    )
    return assemble(actions, targets)


def _to_instance_summary(
    item: _InstanceRow,
    org_id: str,
    api_base_url: str,
) -> AutomationInstanceSummary:
    definition_id = None
    if item.schedule is not None and item.schedule.strip():
        definition_id = _extract_reference_id(item.schedule, "schedule", org_id, api_base_url)
    return AutomationInstanceSummary(
        id=item.id,
        name=item.name,
        upstream_status=item.status,
        definition_id=definition_id,
        start_time=item.start_time,
        end_time=item.end_time,
        percent_completed=_parse_percent(item.percent_completed),
    )


def _to_endpoint_result(item: _EndpointResultRow) -> AutomationEndpointResult:
    bounded_description = (
        item.description[:MAX_STATUS_TEXT_LENGTH] if item.description is not None else None
    )
    state = _map_state(item.status, bounded_description)
    category = _failure_category(item.status, bounded_description)
    return AutomationEndpointResult(
        endpoint_id=item.id,
        endpoint_name=item.endpoint_name,
        upstream_status=item.status,
        state=state,
        failure_category=category,
        time=item.time,
        action_name=item.action_name,
        percent_completed=_parse_percent(item.percent_completed),
    )


def _to_endpoint_step(item: _EndpointDetailRow) -> AutomationEndpointStep:
    bounded_description = (
        item.description[:MAX_STATUS_TEXT_LENGTH] if item.description is not None else None
    )
    return AutomationEndpointStep(
        time=item.time,
        upstream_status=item.status,
        state=_map_state(item.status, bounded_description),
        action_id=item.action_id,
        action_name=item.action_name,
        failure_category=_failure_category(item.status, bounded_description),
    )


def _to_deployment_status(item: _DeploymentStatusRow) -> AutomationDeploymentStatus:
    if (
        (item.success_rate is not None and not 0 <= item.success_rate <= 100)
        or (item.deployment_count is not None and item.deployment_count < 0)
        or (item.failure_count is not None and item.failure_count < 0)
    ):
        raise InvalidUpstreamResponse("Action1 deployment statistics are outside valid ranges")
    return AutomationDeploymentStatus(
        update_id=item.id,
        name=item.name,
        version=item.version,
        vendor=item.vendor,
        success_rate=item.success_rate,
        deployment_count=item.deployment_count,
        failure_count=item.failure_count,
        first_deployed_datetime=item.first_deployed_datetime,
        excluded=item.excluded,
    )


def _map_state(status: AutomationStatus | None, description: str | None) -> OperationState:
    if status == "Success":
        return "success"
    if _contains_offline_evidence(description):
        return "offline_deferred"
    if status in {"Error", "Stopped"}:
        return "failure"
    if status in {"Pending", "Running"}:
        return "pending"
    return "unknown"


def _failure_category(
    status: AutomationStatus | None,
    description: str | None,
) -> FailureCategory | None:
    if status == "Success":
        return None
    text = description.casefold() if description is not None else ""
    if _contains_offline_evidence(description):
        return "offline"
    if any(term in text for term in ("permission", "access denied", "unauthorized")):
        return "permission"
    if any(term in text for term in ("timeout", "timed out")):
        return "timeout"
    if "download" in text:
        return "download"
    if any(term in text for term in ("install", "msi", "package")):
        return "install"
    if any(term in text for term in ("script", "powershell")):
        return "script"
    if "reboot" in text:
        return "reboot"
    if status == "Stopped":
        return "stopped"
    return "unknown" if status in {"Error", "Warning"} else None


def _contains_offline_evidence(description: str | None) -> bool:
    if description is None:
        return False
    text = description.casefold()
    return any(
        term in text for term in ("offline", "disconnected", "not connected", "not responded")
    )


def _parse_percent(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        percent = float(value)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned invalid automation progress") from None
    if not 0 <= percent <= 100:
        raise InvalidUpstreamResponse("Action1 returned invalid automation progress")
    return percent


def _parse_optional_nonnegative_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        parsed = int(value)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned invalid automation retry minutes") from None
    if parsed < 0:
        raise InvalidUpstreamResponse("Action1 returned invalid automation retry minutes")
    return parsed


def _extract_reference_id(
    value: str,
    category: str,
    org_id: str,
    api_base_url: str,
) -> str:
    path = validated_action1_reference_path(
        value,
        api_base_url=api_base_url,
        category=category,
    )
    segments = [segment for segment in path.split("/") if segment]
    resource = "schedules" if category == "schedule" else "instances"
    if resource not in segments:
        raise InvalidUpstreamResponse(f"Action1 returned an invalid {category} reference")
    resource_index = segments.index(resource)
    if resource_index == 0 or segments[resource_index - 1] != "automations":
        raise InvalidUpstreamResponse(f"Action1 returned an invalid {category} reference")
    tail = segments[resource_index + 1 :]
    if len(tail) == 2:
        if unquote(tail[0]) != org_id:
            raise InvalidUpstreamResponse(f"Action1 returned an invalid {category} reference")
        object_id = unquote(tail[1])
    elif len(tail) == 1:
        object_id = unquote(tail[0])
    else:
        raise InvalidUpstreamResponse(f"Action1 returned an invalid {category} reference")
    if not object_id or object_id in {".", ".."}:
        raise InvalidUpstreamResponse(f"Action1 returned an invalid {category} reference")
    return object_id


def _normalize_required_id(value: str) -> str:
    normalized = value.strip()
    if not normalized:
        raise ValueError("automation/instance ID must not be blank")
    return normalized


def _normalize_optional_text(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{name} must not be blank")
    return normalized


def parse_start_time(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        return datetime.strptime(value, ACTION1_TIMESTAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        return None
