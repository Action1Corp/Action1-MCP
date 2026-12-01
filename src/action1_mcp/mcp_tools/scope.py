"""Organization scope policy for MCP tool requests."""

from collections.abc import Mapping
from typing import cast

from action1_mcp.mcp_tools.validation import CallerInputError
from action1_mcp.scope import ConnectionScope


def resolve_organization_id(
    org_id: str | None,
    allowed_org_ids: tuple[str, ...],
) -> str:
    """Resolve omitted single-organization scope or reject unsafe scope."""
    if org_id is None:
        if len(allowed_org_ids) != 1:
            raise CallerInputError(
                "org_id is required unless exactly one organization is configured"
            )
        return allowed_org_ids[0]
    if org_id not in allowed_org_ids:
        raise CallerInputError(f"organization is not allowed: {org_id}")
    return org_id


def validate_scope(
    operation: str, arguments: Mapping[str, object], settings: ConnectionScope
) -> None:
    if operation == "action1_get_fleet_brief":
        org_ids = cast(tuple[str, ...], arguments["org_ids"])
        if set(org_ids) - set(settings.allowed_org_ids):
            raise CallerInputError("organization is not in the configured allowlist")
        return
    if "org_id" not in arguments:
        return
    org_id = arguments["org_id"]
    if org_id is not None and not isinstance(org_id, str):
        raise CallerInputError("organization ID must be a string")
    if operation == "action1_list_audit_events" and org_id is None:
        if not settings.allowed_org_ids:
            raise CallerInputError("audit access requires a configured organization")
        return
    resolve_organization_id(org_id, settings.allowed_org_ids)
