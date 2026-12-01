"""Reusable, model-visible MCP parameter semantics."""

from typing import Annotated

from pydantic import Field

from action1_mcp.limits import MAX_PAGE_LIMIT, SOFTWARE_PAGE_MAX
from action1_mcp.mcp_models.inputs import JSON_INTEGER, OptionalNonBlank

OrganizationId = Annotated[
    OptionalNonBlank,
    Field(description="Allowed organization ID."),
]
PageCursor = Annotated[
    OptionalNonBlank,
    Field(description="Returned next_cursor token."),
]
PageLimit = Annotated[
    int,
    Field(
        ge=1,
        le=MAX_PAGE_LIMIT,
        description="Maximum rows in this page.",
    ),
    JSON_INTEGER,
]
SearchQuery = Annotated[
    OptionalNonBlank,
    Field(description="Case-insensitive catalog text filter."),
]

SoftwareLimit = Annotated[
    int,
    Field(
        ge=1,
        le=SOFTWARE_PAGE_MAX,
        description=f"Maximum software rows per page: {SOFTWARE_PAGE_MAX}.",
    ),
    JSON_INTEGER,
]
