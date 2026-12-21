"""Handwritten MCP context contracts, independent of upstream generation."""

from typing import Literal

from pydantic import ConfigDict

from action1_mcp.mcp_models.bounded import BoundedModel, Text

SearchObjectType = Literal["Endpoint", "SoftwareRepositoryPackage", "Report"]


class OrganizationSummary(BoundedModel):
    """Safe organization fields returned through MCP."""

    model_config = ConfigDict(extra="ignore")
    id: Text
    name: Text
    description: Text = ""


class SearchResult(BoundedModel):
    """Stable identifying fields from one Action1 search hit."""

    model_config = ConfigDict(extra="ignore")
    id: Text
    type: SearchObjectType
    name: Text
    org_id: Text


class Action1ConnectionInfo(BoundedModel):
    """Non-secret connection details safe to return to an MCP client."""

    model_config = ConfigDict(extra="forbid")

    url: Text
    allowed_org_ids: tuple[Text, ...]
    profile: Literal["readonly"] = "readonly"
    next_cursor: Text | None = None
