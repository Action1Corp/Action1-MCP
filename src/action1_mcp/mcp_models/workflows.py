"""Public models for read-only operational workflows."""

from typing import Literal, Self

from pydantic import ConfigDict, Field, model_validator

from action1_mcp.mcp_models.bounded import BoundedModel, Text
from action1_mcp.mcp_models.failures import FailureDisposition
from action1_mcp.mcp_models.updates import ApprovalStatus, SecuritySeverity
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


class FleetOrganizationBrief(BoundedModel):
    """One organization's bounded fleet counts and drill-down exceptions."""

    model_config = ConfigDict(frozen=True)

    org_id: Text
    total_endpoint_count: int | None = Field(
        default=None,
        description="Action1's endpoint population total, or null when the API omitted it.",
    )
    total_vulnerability_count: int | None = Field(
        default=None,
        description=(
            "Action1's total vulnerabilities matching the workflow severity, or null if unknown."
        ),
    )
    total_operation_count: int | None = Field(
        default=None,
        description=(
            "Action1 automation-instance population before the window filter; not a period total. "
            "Null when unknown."
        ),
    )
    sampled_endpoint_count: int = 0
    sampled_vulnerability_count: int = 0
    sampled_operation_count: int = Field(
        default=0,
        description="Source rows sampled before window_days filtering; not a period count.",
    )
    sampled_operation_count_since_cutoff: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Sampled operations with a known start time at or after the UTC cutoff, including "
            "successful and unknown-status operations. There is no upper time bound: future "
            "timestamps also count. Null when the operation sample "
            "was not obtained. Unknown timestamps are excluded; this is not an exhaustive "
            "period total."
        ),
    )
    disconnected_count: int = 0
    stale_count: int = 0
    reboot_required_count: int = 0
    unknown_endpoint_count: int = 0
    severity_filtered_vulnerability_count: int = 0
    unknown_vulnerability_count: int = Field(
        default=0,
        ge=0,
        description=(
            "Sampled vulnerabilities missing remediation status or KEV evidence; each is counted "
            "once. This uncertainty remains visible even when include_unknown is false."
        ),
    )
    known_exploited_count: int = 0
    sla_risk_count: int = 0
    failed_operation_count: int = Field(
        default=0,
        description=(
            "Sampled Error/Stopped operations with a known start at or after the UTC cutoff; "
            "zero does not exclude older failures in the source sample."
        ),
    )
    pending_operation_count: int = Field(
        default=0,
        description=(
            "Sampled Pending/Running operations with a known start at or after the UTC cutoff; "
            "not the pending count across the entire source sample."
        ),
    )
    unknown_operation_count: int = Field(
        default=0,
        description=(
            "Sampled operations with unknown timestamps, plus operations after the cutoff with "
            "unknown status. Missing times leave cutoff membership unknown; unknown-status rows "
            "can overlap sampled_operation_count_since_cutoff."
        ),
    )
    evidence_freshness: Literal["unknown"] = Field(
        default="unknown",
        description="Source freshness is unknown unless an underlying row states it.",
    )
    counts_are_lower_bounds: bool = Field(
        default=False,
        description=(
            "True when page limits, evidence limits, or unknown source fields make one or more "
            "counts lower bounds rather than complete risk totals."
        ),
    )
    timed_out: bool = Field(
        default=False,
        description="True when the workflow stopped at its duration budget.",
    )
    source_failures: tuple[WorkflowSourceFailure, ...] = Field(
        default=(),
        description="Sources that failed; their absence must not be interpreted as zero findings.",
    )
    disconnected_endpoint_ids: tuple[Text, ...] = ()
    stale_endpoint_ids: tuple[Text, ...] = ()
    reboot_endpoint_ids: tuple[Text, ...] = ()
    unknown_endpoint_ids: tuple[Text, ...] = ()
    known_exploited_cve_ids: tuple[Text, ...] = ()
    sla_risk_cve_ids: tuple[Text, ...] = ()
    failed_operation_ids: tuple[Text, ...] = ()
    pending_operation_ids: tuple[Text, ...] = ()
    unknown_operation_ids: tuple[Text, ...] = ()

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        incomplete = (
            self.counts_are_lower_bounds
            or self.timed_out
            or bool(self.source_failures)
            or self.unknown_endpoint_count > 0
            or self.unknown_vulnerability_count > 0
            or self.unknown_operation_count > 0
        )
        object.__setattr__(self, "counts_are_lower_bounds", incomplete)
        return self


class FleetBrief(BoundedModel):
    """Bounded multi-organization fleet exception brief."""

    model_config = ConfigDict(frozen=True)

    window_days: int
    severity: VulnerabilitySeverityFilter
    organizations: tuple[FleetOrganizationBrief, ...]
    partial: bool = Field(
        default=False,
        description="True when any organization contains incomplete or lower-bound evidence.",
    )
    timed_out: bool = Field(
        default=False,
        description="True when any organization collection exhausted the workflow time budget.",
    )
    page_budget_per_organization: int = Field(
        default=3,
        description="Maximum total source pages per organization: one per source.",
    )

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        timed_out = self.timed_out or any(item.timed_out for item in self.organizations)
        incomplete = (
            self.partial
            or timed_out
            or any(item.counts_are_lower_bounds for item in self.organizations)
        )
        object.__setattr__(self, "timed_out", timed_out)
        object.__setattr__(self, "partial", incomplete)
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
    target_match: TargetMatch = Field(
        description="Whether affected-endpoint evidence confirms the requested targets."
    )
    security_severity: SecuritySeverity | None = None
    effective_approval: ApprovalStatus | None = None
    deadline_risk: DeadlineRisk = "unknown"
    sla_deadline: Text | None = None
    reboot_needed: Text | None = None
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
    affected_target_ids: tuple[Text, ...] = ()
    offline_target_ids: tuple[Text, ...] = ()
    server_target_ids: tuple[Text, ...] = ()
    reboot_target_ids: tuple[Text, ...] = ()
    unknown_target_ids: tuple[Text, ...] = ()
    evidence_partial: bool = Field(
        default=False,
        description="True when this candidate depends on capped, failed, or unknown evidence.",
    )

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        incomplete = (
            self.evidence_partial
            or self.security_cves_partial
            or self.decision_state == "unknown"
            or self.target_match == "unknown"
            or self.deadline_risk == "unknown"
            or bool(self.unknown_target_ids)
        )
        object.__setattr__(self, "evidence_partial", incomplete)
        return self


class PatchReadiness(BoundedModel):
    """Bounded patch-decision evidence; never an execution request."""

    model_config = ConfigDict(frozen=True)

    org_id: Text
    group_ids: tuple[Text, ...]
    deadline: Text
    severity: SecuritySeverity
    target_endpoint_count: int = 0
    target_count_is_lower_bound: bool = Field(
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
    update_candidate_population: int | None = Field(
        default=None,
        ge=0,
        description="Validated upstream total before the bounded scan, when Action1 provides it.",
    )
    scanned_update_count: int = Field(
        default=0,
        ge=0,
        description="Number of missing-update rows considered for bounded prioritization.",
    )
    update_scan_budget: int = Field(
        default=MAX_PATCH_UPDATE_SCAN,
        description="Maximum missing-update rows scanned before candidate selection.",
    )
    update_candidate_budget: int = Field(
        default=MAX_PATCH_UPDATES,
        description="Maximum missing-update candidates evaluated by the workflow.",
    )
    candidate_selection_basis: Literal["earliest_known_sla_then_source_order"] = Field(
        default="earliest_known_sla_then_source_order",
        description="Known SLA deadlines sort earliest first; unknown values retain source order.",
    )

    @model_validator(mode="after")
    def derive_completeness(self) -> Self:
        incomplete = (
            self.partial
            or self.timed_out
            or self.target_count_is_lower_bound
            or bool(self.source_failures)
            or any(candidate.evidence_partial for candidate in self.candidates)
            or self.scanned_update_count > self.update_candidate_budget
            or (
                self.update_candidate_population is not None
                and self.update_candidate_population > self.scanned_update_count
            )
        )
        object.__setattr__(self, "partial", incomplete)
        return self
