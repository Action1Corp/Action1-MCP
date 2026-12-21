"""Public models for read-only operational workflows."""

from typing import Literal, Self

from pydantic import ConfigDict, Field, model_validator

from action1_mcp.mcp_models.bounded import BoundedModel, Text
from action1_mcp.mcp_models.failures import FailureDisposition
from action1_mcp.mcp_models.updates import ApprovalStatus, CvePage, SecuritySeverity
from action1_mcp.mcp_models.vulnerabilities import VulnerabilitySeverityFilter

MAX_PATCH_UPDATES = 10
MAX_PATCH_UPDATE_SCAN = 100
DecisionState = Literal["ready", "review", "blocked", "unknown"]
TargetMatch = Literal["confirmed", "unknown"]
DeadlineRisk = Literal["overdue", "due_by_deadline", "after_deadline", "unknown"]
WorkflowSource = Literal[
    "endpoints",
    "vulnerabilities",
    "automations",
    "group_members",
    "updates",
    "affected_endpoints",
]


class WorkflowSourceFailure(BoundedModel):
    """Sanitized identity of one unavailable workflow evidence source."""

    source: WorkflowSource = Field(description="Bounded evidence source that could not be read.")
    failure: FailureDisposition = Field(
        description=(
            "Sanitized category and exactly one recovery disposition; it is not proof that the "
            "source has no data."
        )
    )


class Finding(BoundedModel):
    """Count in the sample and up to 20 matching IDs."""

    model_config = ConfigDict(frozen=True)
    count: int = Field(ge=0)
    ids: tuple[Text, ...]


class Sample(BoundedModel):
    """Population for the stated scope and number of rows examined."""

    model_config = ConfigDict(frozen=True)
    total: int | None = Field(ge=0)
    sampled: int = Field(ge=0)


class FleetEndpoints(Sample):
    disconnected: Finding
    stale: Finding
    reboot: Finding
    unknown: Finding


class FleetVulnerabilities(Sample):
    """All counts, including total, apply only to this severity."""

    severity: VulnerabilitySeverityFilter
    known_exploited: Finding
    sla_risk: Finding
    unknown: int = Field(ge=0, description="Rows missing remediation or KEV evidence.")


class FleetRuns(Sample):
    """Total and sampled precede the cutoff. Failed and pending use it."""

    since_cutoff: int = Field(
        ge=0, description="Known starts at or after cutoff, including future starts."
    )
    failed: Finding
    pending: Finding
    unknown: Finding = Field(
        description="Missing start or unknown status since cutoff. May overlap since_cutoff."
    )


class FleetOrganizationBrief(BoundedModel):
    """A null section means the source was not obtained."""

    model_config = ConfigDict(frozen=True)

    org_id: Text
    endpoints: FleetEndpoints | None = None
    vulnerabilities: FleetVulnerabilities | None = None
    runs: FleetRuns | None = None
    lower_bounds: bool = False
    timed_out: bool = False
    source_failures: tuple[WorkflowSourceFailure, ...] = ()

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        incomplete = (
            self.lower_bounds
            or self.timed_out
            or bool(self.source_failures)
            or self.endpoints is None
            or self.endpoints.unknown.count > 0
            or self.vulnerabilities is None
            or self.vulnerabilities.unknown > 0
            or self.runs is None
            or self.runs.unknown.count > 0
        )
        object.__setattr__(self, "lower_bounds", incomplete)
        return self


class FleetBrief(BoundedModel):
    """Bounded multi-organization fleet exception brief."""

    model_config = ConfigDict(frozen=True)

    window_days: int
    freshness: Literal["unknown"] = "unknown"
    organizations: tuple[FleetOrganizationBrief, ...]
    partial: bool = Field(
        default=False,
        description="True when any organization contains incomplete or lower-bound evidence.",
    )
    timed_out: bool = Field(
        default=False,
        description="True when any organization collection exhausted the workflow time budget.",
    )

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        timed_out = self.timed_out or any(item.timed_out for item in self.organizations)
        incomplete = (
            self.partial or timed_out or any(item.lower_bounds for item in self.organizations)
        )
        object.__setattr__(self, "timed_out", timed_out)
        object.__setattr__(self, "partial", incomplete)
        return self


class PatchTargets(BoundedModel):
    """Affected endpoint IDs within the requested groups and their overlapping signals."""

    model_config = ConfigDict(frozen=True)
    affected_ids: tuple[Text, ...] = ()
    offline_ids: tuple[Text, ...] = ()
    server_ids: tuple[Text, ...] = ()
    reboot_ids: tuple[Text, ...] = ()
    unknown_ids: tuple[Text, ...] = ()
    partial: bool = False
    match: TargetMatch = "unknown"

    @model_validator(mode="after")
    def derive_match(self) -> Self:
        object.__setattr__(self, "match", "confirmed" if self.affected_ids else "unknown")
        return self


class PatchCandidate(BoundedModel):
    """One reviewable missing-update candidate for exact target endpoint IDs."""

    model_config = ConfigDict(frozen=True)

    package_id: Text
    version_id: Text
    name: Text
    version: Text | None = None
    decision_state: DecisionState = Field(
        description="Evidence-derived readiness state; never an authorization to deploy."
    )
    targets: PatchTargets
    security_severity: SecuritySeverity | None = None
    effective_approval: ApprovalStatus | None = None
    deadline_risk: DeadlineRisk = "unknown"
    sla_deadline: Text | None = None
    reboot_needed: Text | None = None
    cves: CvePage = CvePage()
    evidence_partial: bool = Field(
        default=False,
        description="True when this candidate depends on capped, failed, or unknown evidence.",
    )

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        incomplete = (
            self.evidence_partial
            or self.cves.partial
            or self.decision_state == "unknown"
            or self.targets.match == "unknown"
            or self.targets.partial
            or self.deadline_risk == "unknown"
            or bool(self.targets.unknown_ids)
        )
        object.__setattr__(self, "evidence_partial", incomplete)
        return self


class UpdateScan(BoundedModel):
    """Missing updates matching severity before prioritization by SLA deadline."""

    model_config = ConfigDict(frozen=True)
    total: int | None = Field(default=None, ge=0)
    scanned: int = Field(default=0, ge=0)
    limit: int = MAX_PATCH_UPDATE_SCAN
    candidate_limit: int = MAX_PATCH_UPDATES
    order: Literal["earliest_known_sla_then_source_order"] = "earliest_known_sla_then_source_order"


class PatchReadiness(BoundedModel):
    """Bounded patch-decision evidence; never an execution request."""

    model_config = ConfigDict(frozen=True)

    org_id: Text
    group_ids: tuple[Text, ...]
    deadline: Text
    severity: SecuritySeverity
    target_count: int = 0
    target_lower_bound: bool = Field(
        default=False,
        description="True when bounded or unavailable membership prevents a complete target count.",
    )
    candidates: tuple[PatchCandidate, ...] = Field(
        default=(),
        description="Bounded update candidates with per-candidate decision evidence.",
    )
    partial: bool = Field(
        default=False,
        description="True when any target or candidate evidence is incomplete or unknown.",
    )
    timed_out: bool = Field(
        default=False,
        description="True when collection stopped at the workflow duration budget.",
    )
    source_failures: tuple[WorkflowSourceFailure, ...] = Field(
        default=(),
        description="Unavailable sources whose missing evidence must remain explicit.",
    )
    source_freshness: Literal["unknown"] = Field(
        default="unknown",
        description="Freshness of update and impact sources; currently unknown.",
    )
    scan: UpdateScan = UpdateScan()

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        incomplete = (
            self.partial
            or self.timed_out
            or self.target_lower_bound
            or bool(self.source_failures)
            or any(candidate.evidence_partial for candidate in self.candidates)
            or self.scan.scanned > self.scan.candidate_limit
            or (self.scan.total is not None and self.scan.total > self.scan.scanned)
        )
        object.__setattr__(self, "partial", incomplete)
        return self
