"""MCP tool for inspecting safe Action1 connection configuration."""

from action1_mcp.mcp_models.context import Action1ConnectionInfo
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.validation import ToolServer
from action1_mcp.scope import ConnectionScope


def build_connection_info(settings: ConnectionScope) -> Action1ConnectionInfo:
    """Build connection information while deliberately excluding credentials."""
    return Action1ConnectionInfo(
        url=str(settings.url),
        allowed_org_ids=settings.allowed_org_ids,
    )


def register_connection_info_tool(server: ToolServer, settings: ConnectionScope) -> None:
    """Register the safe connection-information tool on an MCP server."""

    async def get_action1_connection_info() -> Action1ConnectionInfo:
        """Return non-secret connection scope and read-only access profile.

        Returns effective process scope without credentials. Automatic scope waits for discovery;
        explicit scope is available without live health checks.
        """
        return build_connection_info(settings)

    server.register(
        name="action1_get_connection_info",
        title="Get Action1 connection scope",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
    )(get_action1_connection_info)
