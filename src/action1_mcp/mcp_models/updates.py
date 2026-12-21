"""Handwritten MCP updates contracts, independent of upstream generation."""

from typing import Literal, Self

from pydantic import ConfigDict, Field, model_validator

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


class CvePage(BoundedModel):
    """CVE entries for a single package version. Null total means unknown."""

    model_config = ConfigDict(frozen=True)
    ids: tuple[Text, ...] = ()
    offset: int = Field(default=0, ge=0)
    total: int | None = Field(default=None, ge=0)
    partial: bool = False

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        fragment = self.offset > 0 or (self.total is not None and len(self.ids) < self.total)
        object.__setattr__(self, "partial", fragment)
        return self


class UpdateVersion(BoundedModel):
    """Stable identity and observed evidence for one update version."""

    package_id: Text
    version_id: Text
    version: Text | None = None
    release_date: Text | None = None
    update_type: Text | None = None
    security_severity: SecuritySeverity | None = None
    approval_status: ApprovalStatus | None = None
    scoped_approvals: tuple[ScopedApproval, ...] = ()
    cves: CvePage = CvePage()
    deployment_status: Literal["unknown"] = "unknown"
    source_freshness: Literal["unknown"] = "unknown"


class MissingUpdate(UpdateVersion):
    """One missing package version with stable drill-down IDs."""

    name: Text
    outdated_version: Text | None = None
    sla_deadline: Text | None = None
    sla_status: UpdateSlaStatus | None = None
    reboot_needed: RebootEvidence | None = None
    organization_ids: tuple[Text, ...] = ()


class UpdateVersionEvidence(UpdateVersion):
    """Version identity and optional details for affected-endpoint impact."""

    minimum_agent_version: Text | None = None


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
