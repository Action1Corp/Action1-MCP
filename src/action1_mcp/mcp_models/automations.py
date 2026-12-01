"""Handwritten MCP automations contracts, independent of upstream generation."""

from typing import Literal

from pydantic import ConfigDict

from action1_mcp.mcp_models.bounded import BoundedModel, Text

AutomationStatus = Literal["Pending", "Stopped", "Running", "Success", "Warning", "Error"]


OperationState = Literal["success", "failure", "pending", "offline_deferred", "unknown"]


FailureCategory = Literal[
    "permission",
    "timeout",
    "download",
    "install",
    "script",
    "reboot",
    "offline",
    "stopped",
    "unknown",
]


class AutomationScheduleSummary(BoundedModel):
    """Stable schedule identity and recorded run references."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["schedule"] = "schedule"
    id: Text
    name: Text
    last_instance_id: Text | None = None
    last_run: Text | None = None
    next_run: Text | None = None


class AutomationInstanceSummary(BoundedModel):
    """Stable execution identity, source status, timing and progress."""

    model_config = ConfigDict(extra="forbid")

    kind: Literal["instance"] = "instance"
    id: Text
    name: Text
    upstream_status: AutomationStatus | None = None
    definition_id: Text | None = None
    start_time: Text | None = None
    end_time: Text | None = None
    percent_completed: float | None = None


class AutomationEndpointResult(BoundedModel):
    """One endpoint's bounded automation outcome without arbitrary result text."""

    endpoint_id: Text
    endpoint_name: Text
    upstream_status: AutomationStatus | None = None
    state: OperationState
    failure_category: FailureCategory | None = None
    time: Text | None = None
    action_name: Text | None = None
    percent_completed: float | None = None


class OperationStatus(BoundedModel):
    """Exact automation-instance state."""

    operation_id: Text
    name: Text
    upstream_status: AutomationStatus | None = None
    state: OperationState
    start_time: Text | None = None
    end_time: Text | None = None
    percent_completed: float | None = None


class AutomationActionSummary(BoundedModel):
    """Bounded stable identity for one configured automation action."""

    action_id: Text | None = None
    name: Text
    template_id: Text | None = None


class AutomationTarget(BoundedModel):
    """Stable endpoint or group target identity from an automation definition."""

    target_id: Text
    target_type: Text


class AutomationDefinition(BoundedModel):
    """Exact schedule definition without arbitrary action-specific payloads."""

    automation_id: Text
    name: Text
    retry_minutes: int | None = None
    settings: Text | None = None
    settings_timezone: Literal["UTC", "LOCALTIME"] | None = None
    last_run: Text | None = None
    last_instance_id: Text | None = None
    next_run: Text | None = None
    actions: tuple[AutomationActionSummary, ...] = ()
    targets: tuple[AutomationTarget, ...] = ()
    actions_partial: bool = False
    targets_partial: bool = False


class AutomationEndpointStep(BoundedModel):
    """One sanitized action step for one endpoint in an automation instance."""

    time: Text | None = None
    upstream_status: AutomationStatus | None = None
    state: OperationState
    action_id: Text | None = None
    action_name: Text | None = None
    failure_category: FailureCategory | None = None


class AutomationEndpointDetails(BoundedModel):
    """Bounded sanitized action history for one exact instance and endpoint."""

    instance_id: Text
    endpoint_id: Text
    steps: tuple[AutomationEndpointStep, ...] = ()
    partial: bool = False


class AutomationDeploymentStatus(BoundedModel):
    """Aggregate package deployment evidence across one automation schedule's runs."""

    update_id: Text
    name: Text
    version: Text | None = None
    vendor: Text | None = None
    success_rate: float | None = None
    deployment_count: int | None = None
    failure_count: int | None = None
    first_deployed_datetime: Text | None = None
    excluded: Literal["Yes", "No"] | None = None


class AutomationDeploymentEvidence(BoundedModel):
    """Bounded deployment statistics for one exact schedule."""

    automation_id: Text
    statuses: tuple[AutomationDeploymentStatus, ...] = ()
    total_items: int | None = None
    partial: bool = False
