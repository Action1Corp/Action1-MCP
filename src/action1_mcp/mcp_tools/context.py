"""MCP tools for fixed Action1 identity and organization context."""

from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import Field

from action1_mcp.adapters.context import ContextReader
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, page_budget
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.context import OrganizationSummary, SearchResult
from action1_mcp.mcp_models.inputs import NonBlank, OptionalNonBlank
from action1_mcp.mcp_models.parameters import PageCursor, PageLimit, SearchQuery
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.scope import resolve_organization_id
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.pagination import bounded_prefix
from action1_mcp.scope import ConnectionScope


def register_context_tools(
    server: ToolServer,
    context_reader: ContextReader,
    settings: ConnectionScope,
) -> None:
    """Register organization discovery and cross-object search tools."""

    async def list_organizations(
        ctx: Context[object, object],
        query: SearchQuery = None,
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[OrganizationSummary]]:
        """List names and descriptions of allowed Action1 organizations.

        For configured IDs and default scope, use action1_get_connection_info.
        """
        cursors = CursorCodec.for_context(ctx)
        page = await context_reader.list_organizations(
            query=query, offset=cursors.decode(cursor), limit=limit
        )
        return ToolResult.build(
            data=page.items,
            org_ids=tuple(item.id for item in page.items),
            next_cursor=cursors.encode(page.next_offset),
        )

    async def search_action1(
        query: Annotated[
            NonBlank,
            Field(min_length=1, description="Non-empty text to match against supported objects."),
        ],
        org_id: Annotated[
            OptionalNonBlank,
            Field(description="Allowed organization ID."),
        ] = None,
    ) -> ToolResult[list[SearchResult]]:
        """Find up to ten combined endpoint, software package, or saved-report matches by name.

        Use returned IDs for details and inventory tools for exhaustive lists.
        """
        resolved_org_id = resolve_organization_id(org_id, settings.allowed_org_ids)
        results, capped = bounded_prefix(
            await context_reader.search(resolved_org_id, query),
            max_bytes=page_budget(resolved_org_id),
        )
        return ToolResult.build(
            data=results,
            org_ids=(resolved_org_id,),
            partial=capped,
            warnings=(
                ("search byte budget reached; narrow the query; no continuation",) if capped else ()
            ),
        )

    server.register(
        name="action1_list_organizations",
        title="List Action1 organizations",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(list_organizations)
    server.register(
        name="action1_search",
        title="Search Action1 objects",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(search_action1)
