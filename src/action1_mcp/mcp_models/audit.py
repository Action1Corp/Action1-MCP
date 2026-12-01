"""Handwritten MCP audit contracts, independent of upstream generation."""

from typing import Annotated, Literal

from pydantic import StringConstraints

from action1_mcp.mcp_models.bounded import BoundedModel, Text

AuditTimestamp = Annotated[
    Text,
    StringConstraints(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}$"),
]

AuditEventType = Literal[
    "POST",
    "GET",
    "PATCH",
    "DELETE",
    "Login",
    "Remote Connect",
    "Remote Disconnect",
    "Create User",
    "Create Package",
    "Generate Recovery Code",
    "Enable App-based MFA",
    "Revert to Email-based MFA",
    "Recover App-based MFA",
    "View Report",
    "Download Agent",
    "Download Deployer",
    "Search",
    "Export Report",
]


AuditEventName = Annotated[
    Text, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)
]


class AuditEvent(BoundedModel):
    """Bounded audit evidence without arbitrary detail values."""

    event_id: Text
    event: AuditEventName
    timestamp: Text
    org_id: Text
    org_name: Text | None = None
    actor_id: Text | None = None
    actor_name: Text | None = None
    object_name: Text | None = None
    object_path: Text | None = None
    status: Text | None = None
    detail_keys: tuple[Text, ...] = ()
    details_partial: bool = False
