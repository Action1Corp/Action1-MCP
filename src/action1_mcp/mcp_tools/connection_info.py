"""MCP tool for inspecting safe Action1 connection configuration."""

from mcp.server.mcpserver.context import Context

from action1_mcp.limits import page_budget
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.context import Action1ConnectionInfo
from action1_mcp.mcp_models.parameters import PageCursor
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.pagination import bounded_page
from action1_mcp.scope import ConnectionScope


def register_connection_info_tool(server: ToolServer, settings: ConnectionScope) -> None:
    """Register the safe connection-information tool on an MCP server."""

    async def get_action1_connection_info(
        ctx: Context[object, object], cursor: PageCursor = None
    ) -> Action1ConnectionInfo:
        """Return non-secret connection scope and read-only access profile.

        Returns effective process scope without credentials. Automatic scope waits for discovery;
        explicit scope is available without live health checks. Follow next_cursor to collect
        all allowed_org_ids before inferring a single organization.
        """
        cursors = CursorCodec.for_context(ctx)
        offset = cursors.decode(cursor)
        url = str(settings.url)
        page = bounded_page(
            settings.allowed_org_ids[offset:],
            offset=offset,
            has_next=False,
            max_bytes=page_budget(url),
        )
        return Action1ConnectionInfo(
            url=url, allowed_org_ids=tuple(page.items), next_cursor=cursors.encode(page.next_offset)
        )

    server.register(
        name="action1_get_connection_info",
        title="Get Action1 connection scope",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(get_action1_connection_info)
