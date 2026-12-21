"""Handwritten MCP endpoints contracts, independent of upstream generation."""

from typing import Literal

from pydantic import ConfigDict, Field

from action1_mcp.mcp_models.bounded import BoundedModel, Text

EndpointStatus = Literal["Connected", "Disconnected", "Pending Uninstall"]


OnlineStatus = Literal["SUCCESS", "WARNING", "ERROR"]


RebootRequired = Literal["Yes", "No"]


EndpointPlatform = Literal["Windows", "Mac", "Linux"]


HealthStatus = Literal["SUCCESS", "WARNING", "ERROR", "UNDEFINED"]


HealthStatusFilter = Literal["SUCCESS", "WARNING", "ERROR"]


Freshness = Literal["fresh", "stale", "unknown"]


MembershipSource = Literal["manual", "criteria", "unknown"]


ResponseFreshness = Literal["live", "cache", "unknown"]


SoftwareUpdateStatus = Literal["Update Available", "Current", "None"]


class EndpointSummary(BoundedModel):
    """Bounded endpoint identity, operational state, and posture signals."""

    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    id: Text
    name: Text
    status: EndpointStatus | None = None
    online_status: OnlineStatus | None = None
    last_seen: Text | None = None
    platform: EndpointPlatform | None = None
    operating_system: Text | None = Field(default=None, alias="OS")
    reboot_required: RebootRequired | None = None
    agent_version: Text | None = None
    agent_install_date: Text | None = None
    last_boot_time: Text | None = None
    update_status: HealthStatus | None = None
    vulnerability_status: HealthStatus | None = None

    @property
    def freshness(self) -> Freshness:
        if self.online_status == "SUCCESS":
            return "fresh"
        if self.online_status in {"WARNING", "ERROR"}:
            return "stale"
        return "unknown"

    @property
    def has_unknown_status(self) -> bool:
        return self.status is None or self.online_status is None or self.reboot_required is None


class InstalledSoftware(BoundedModel):
    """One installed-software row for an exact endpoint."""

    name: Text
    version: Text | None = None
    vendor: Text | None = None
    install_type: Text | None = None
    install_location: Text | None = None
    installed_for: Text | None = None
    install_date: Text | None = None
    last_refresh: Text | None = None
    response_type: ResponseFreshness = "unknown"


class InstalledSoftwareUpdate(BoundedModel):
    """Stable missing-update reference attached to aggregate software evidence."""

    package_id: Text
    version_id: Text
    version: Text | None = None


class InstalledSoftwareSummary(BoundedModel):
    """One organization-wide product/version row with bounded update references."""

    row_id: Text
    drilldown_report_id: Text | None = None
    drilldown_row_id: Text | None = None
    name: Text
    version: Text | None = None
    vendor: Text | None = None
    platform: EndpointPlatform | None = None
    install_type: Text | None = None
    update_status: SoftwareUpdateStatus | None = None
    endpoint_count: int | None = None
    missing_updates: tuple[InstalledSoftwareUpdate, ...] = ()
    missing_updates_partial: bool = False
    last_refresh: Text | None = None
    response_type: ResponseFreshness = "unknown"


class EndpointDetails(BoundedModel):
    """One endpoint with normalized posture and optional bounded inventory."""

    endpoint: EndpointSummary
    installed_software: list[InstalledSoftware] | None = Field(
        description="Null when not requested. An empty list means the requested page had no rows."
    )
    freshness: Freshness


class EndpointGroup(BoundedModel):
    """Safe identity and description for one endpoint group."""

    model_config = ConfigDict(extra="ignore")

    id: Text
    name: Text
    description: Text = ""


class GroupMember(EndpointSummary):
    """Endpoint summary plus its group membership source."""

    added_via: MembershipSource = "unknown"
