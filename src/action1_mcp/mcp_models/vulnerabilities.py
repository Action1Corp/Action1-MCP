"""Handwritten MCP vulnerabilities contracts, independent of upstream generation."""

from typing import Literal

from action1_mcp.mcp_models.bounded import BoundedModel, Text

VulnerabilitySeverityFilter = Literal["Critical", "High", "Medium", "Low"]


VulnerabilitySeverity = Literal[VulnerabilitySeverityFilter, "None"]


CisaEvidence = Literal["Yes", "No"]


RemediationStatus = Literal[
    "Overdue",
    "Due_soon",
    "All_remediation_related",
    "Not_required_yet",
    "Compensated",
    "All_sla_related",
]


RemediationStatusFilter = Literal[
    "Overdue",
    "Due_soon",
    "Overdue_due_soon",
    "Due_later",
    "Control_applied",
    "All_except_control_applied",
]


class AvailableRemediation(BoundedModel):
    """Stable Action1 package/version mapping for a vulnerability."""

    package_id: Text
    version_id: Text
    version: Text | None = None


class AffectedProduct(BoundedModel):
    """Bounded product/version evidence linked to one vulnerability."""

    product_name: Text
    platform: Literal["Windows", "Mac", "Linux"] | None = None
    endpoint_count: int | None = None
    vulnerable_versions: tuple[Text, ...] = ()
    available_remediations: tuple[AvailableRemediation, ...] = ()
    remediation_availability: bool | None = None


class VulnerabilitySummary(BoundedModel):
    """Organization-specific vulnerability evidence without safety inference."""

    cve_id: Text
    score: float | None = None
    published_date: Text | None = None
    remediation_status: RemediationStatus | None = None
    remediation_deadline: Text | None = None
    affected_endpoint_count: int | None = None
    cisa_kev: CisaEvidence | None = None
    remediable: bool | None = None
    affected_products: tuple[AffectedProduct, ...] = ()
    nested_evidence_partial: bool = False
    source_freshness: Literal["unknown"] = "unknown"


class VulnerabilityDetail(BoundedModel):
    """Bounded CVE description and scoring evidence."""

    cve_id: Text
    severity: VulnerabilitySeverity | None = None
    score: float | None = None
    published_date: Text | None = None
    description: Text | None = None
    description_truncated: bool = False
    vector: Text | None = None
    attack_vector: Text | None = None
    attack_complexity: Text | None = None
    cisa_kev: CisaEvidence | None = None
    known_ransomware_use: CisaEvidence | None = None


class VulnerableEndpoint(BoundedModel):
    """Stable affected endpoint identity with bounded product names."""

    endpoint_id: Text
    endpoint_name: Text
    operating_system: Text | None = None
    product_names: tuple[Text, ...] = ()
    product_evidence_partial: bool = False


class VulnerabilityImpact(BoundedModel):
    """Exact CVE evidence and one bounded affected-endpoint page."""

    vulnerability: VulnerabilitySummary
    detail: VulnerabilityDetail
    affected_endpoints: list[VulnerableEndpoint]


class VulnerabilityRemediation(BoundedModel):
    """Bounded compensating-control evidence recorded for one CVE."""

    remediation_id: Text
    product_name: Text
    comment: Text | None = None
    comment_truncated: bool = False
    creation_date: Text | None = None
    actor_id: Text | None = None
    actor_name: Text | None = None
