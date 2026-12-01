"""Handwritten MCP updates contracts, independent of upstream generation."""

from typing import Literal

from pydantic import ConfigDict, Field

from action1_mcp.mcp_models.bounded import BoundedModel, Text

SecuritySeverity = Literal[
    "Critical",
    "Important",
    "Moderate",
    "Low",
    "Unspecified",
    "Other",
]


ApprovalStatus = Literal["New", "Approved", "Declined"]


ApprovalStatusFilter = Literal["New", "Approved", "Declined", "-Declined"]


OnlyLatestFilter = Literal["Yes", "No"]


UpdateSlaStatus = Literal[
    "Update Available",
    "Control applied",
    "Due later",
    "Due soon",
    "Overdue",
]


RebootEvidence = Literal["Possibly", "Unknown", "Never", "Always"]


class ScopedApproval(BoundedModel):
    """Approval evidence at enterprise or organization scope."""

    model_config = ConfigDict(extra="ignore")

    type: Literal["Organization", "Enterprise"]
    status: ApprovalStatus | None = None
    organization_id: Text | None = None


class MissingUpdate(BoundedModel):
    """One missing package version with stable drill-down IDs."""

    package_id: Text
    version_id: Text
    name: Text
    version: Text | None = None
    outdated_version: Text | None = None
    update_type: Text | None = None
    security_severity: SecuritySeverity | None = None
    approval_status: ApprovalStatus | None = None
    scoped_approvals: tuple[ScopedApproval, ...] = ()
    release_date: Text | None = None
    sla_deadline: Text | None = None
    sla_status: UpdateSlaStatus | None = None
    reboot_needed: RebootEvidence | None = None
    security_cves: tuple[Text, ...] = ()
    security_cves_partial: bool = Field(
        default=False, description="This row contains only a CVE fragment."
    )
    security_cves_offset: int = Field(
        default=0, ge=0, description="Zero-based position of this CVE fragment."
    )
    security_cves_total: int | None = Field(
        default=None, ge=0, description="Source CVE entry count; null means unknown."
    )
    organization_ids: tuple[Text, ...] = ()
    deployment_status: Literal["unknown"] = "unknown"
    source_freshness: Literal["unknown"] = "unknown"


class UpdateVersionEvidence(BoundedModel):
    """Version identity and optional details for affected-endpoint impact."""

    package_id: Text
    version_id: Text
    version: Text | None = None
    release_date: Text | None = None
    update_type: Text | None = None
    security_severity: SecuritySeverity | None = None
    approval_status: ApprovalStatus | None = None
    scoped_approvals: tuple[ScopedApproval, ...] = ()
    security_cves: tuple[Text, ...] = ()
    security_cves_partial: bool = Field(
        default=False, description="This row contains only a CVE fragment."
    )
    security_cves_offset: int = Field(
        default=0, ge=0, description="Zero-based position of this CVE fragment."
    )
    security_cves_total: int | None = Field(
        default=None, ge=0, description="Source CVE entry count; null means unknown."
    )
    minimum_agent_version: Text | None = None
    deployment_status: Literal["unknown"] = "unknown"
    source_freshness: Literal["unknown"] = "unknown"


class UpdateAffectedEndpoint(BoundedModel):
    """Stable endpoint evidence for one missing package version."""

    endpoint_id: Text
    endpoint_name: Text
    installed_version: Text | None = None


class UpdateImpact(BoundedModel):
    """Exact update version and one bounded affected-endpoint page."""

    update: UpdateVersionEvidence
    affected_endpoints: list[UpdateAffectedEndpoint]
    affected_endpoints_offset: int = Field(default=0, ge=0)


def validate_sla_day_range(
    start_value: int | None,
    end_value: int | None,
) -> tuple[int | None, int | None]:
    for value in (start_value, end_value):
        if value is not None and (type(value) is not int or value < 1):
            raise ValueError("SLA day filters must be positive integer offsets from now")
    if start_value is not None and end_value is not None and start_value > end_value:
        raise ValueError("sla_start_day must not exceed sla_end_day")
    return start_value, end_value
