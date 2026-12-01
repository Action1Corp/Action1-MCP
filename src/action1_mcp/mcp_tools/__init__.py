"""Shared declarations for the Action1 MCP tool catalog."""

from mcp.types import ToolAnnotations

READ_ONLY_TOOL_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)
