"""Handwritten MCP reports contracts, independent of upstream generation."""

from typing import Literal

from pydantic import ConfigDict, Field

from action1_mcp.mcp_models.bounded import BoundedModel, Text
from action1_mcp.mcp_models.inputs import OptionalNonBlank

ReportResponseType = Literal["live", "cache", "unknown"]


ReportState = Literal["pending", "partial", "failed", "complete", "unknown"]


ReportErrorCategory = Literal["permission", "timeout", "offline", "execution", "unknown"]


type ReportFieldValue = Text | int | float | bool | None


class ReportSummary(BoundedModel):
    """Safe identifying fields for an enterprise-wide Action1 report."""

    id: Text
    name: Text
    description: Text = ""
    category_id: Text | None = None
    builtin: Literal["yes", "no"] | None = None
    simple: Literal["yes", "no"] | None = None


class ReportFilters(BoundedModel):
    """Documented read-only filters accepted by the report data route."""

    model_config = ConfigDict(extra="forbid")

    query: OptionalNonBlank = Field(default=None, description="Optional report-row text filter.")
    endpoint_id: OptionalNonBlank = Field(default=None, description="Optional exact endpoint ID.")
    live_only: bool | None = Field(
        default=None, description="Retain only confirmed live rows if true."
    )
    include_details: bool = Field(
        default=False, description="Include bounded detail fields if true."
    )


class ReportRow(BoundedModel):
    """One bounded report row with stable source ID and freshness evidence."""

    row_id: Text
    fields: dict[Text, ReportFieldValue]
    fields_partial: bool = False
    last_refresh: Text | None = None
    response_type: ReportResponseType = "unknown"


class ReportGeneration(BoundedModel):
    """Requests, live responses and errors for the whole report generation."""

    sent: int | None = None
    live: int | None = None
    errors: int | None = None


class ReturnedRows(BoundedModel):
    """Freshness of rows on this page only."""

    live: int
    cached: int
    unknown: int


class ReportRunEvidence(BoundedModel):
    """One bounded report page and its documented generation counters."""

    report_id: Text
    applied_filters: ReportFilters
    rows: list[ReportRow]
    generation: ReportGeneration
    last_requery: Text | None = None
    returned: ReturnedRows


class ReportDrilldownEvidence(BoundedModel):
    """Bounded detail rows behind one exact report summary row."""

    report_id: Text
    parent_row_id: Text
    query: Text | None = None
    live_only: bool | None = None
    rows: list[ReportRow]


class ReportErrorEvidence(BoundedModel):
    """Sanitized report error identity without arbitrary upstream error text."""

    error_id: Text
    timestamp: Text | None = None
    endpoint_id: Text | None = None
    endpoint_name: Text | None = None
    category: ReportErrorCategory = "unknown"


class ReportStatus(BoundedModel):
    """Evidence-derived report generation state and bounded errors."""

    report_id: Text
    state: ReportState
    last_requery: Text | None = None
    generation: ReportGeneration
    unresolved_endpoints: int | None = None
    unresolved_state: Literal["offline_or_pending", "none", "unknown"] = "unknown"
    errors: list[ReportErrorEvidence]
