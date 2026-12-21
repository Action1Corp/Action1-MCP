"""MCP tool for bounded and allowlist-scoped Action1 audit evidence."""

from typing import Annotated

from mcp.server.mcpserver.context import Context
from pydantic import Field

from action1_mcp.adapters.audit import (
    MAX_AUDIT_EVENT_FILTERS,
    AuditReader,
    validate_events,
    validate_time_window,
)
from action1_mcp.limits import DEFAULT_PAGE_LIMIT
from action1_mcp.mcp_cursors import CursorCodec
from action1_mcp.mcp_models.audit import AuditEvent, AuditEventType, AuditTimestamp
from action1_mcp.mcp_models.inputs import OptionalNonBlank
from action1_mcp.mcp_models.parameters import OrganizationId, PageCursor, PageLimit
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_tools import READ_ONLY_TOOL_ANNOTATIONS
from action1_mcp.mcp_tools.validation import (
    CallerInputError,
    RequestFields,
    ToolServer,
    typed_request_validator,
)
from action1_mcp.scope import ConnectionScope


class _AuditWindow(RequestFields):
    time_from: AuditTimestamp
    time_to: AuditTimestamp
    events: tuple[AuditEventType, ...]


def register_audit_tool(
    server: ToolServer,
    audit_reader: AuditReader,
    settings: ConnectionScope,
) -> None:
    """Register the read-only audit event tool."""

    def validate_audit_window(request: _AuditWindow) -> None:
        try:
            validate_time_window(request.time_from, request.time_to)
            validate_events(request.events)
        except ValueError as error:
            raise CallerInputError("invalid audit filters") from error

    async def list_audit_events(
        ctx: Context[object, object],
        time_from: Annotated[
            AuditTimestamp,
            Field(description="Inclusive UTC start in YYYY-MM-DD_HH-MM-SS format."),
        ],
        time_to: Annotated[
            AuditTimestamp,
            Field(description="Inclusive UTC end in YYYY-MM-DD_HH-MM-SS format."),
        ],
        org_id: OrganizationId = None,
        actor: Annotated[
            OptionalNonBlank,
            Field(description="Optional exact or API-supported actor filter."),
        ] = None,
        events: Annotated[
            tuple[AuditEventType, ...],
            Field(
                max_length=MAX_AUDIT_EVENT_FILTERS,
                description="Optional Action1 audit event types to include.",
            ),
        ] = (),
        cursor: PageCursor = None,
        limit: PageLimit = DEFAULT_PAGE_LIMIT,
    ) -> ToolResult[list[AuditEvent]]:
        """List audit events in an explicit time window of at most 31 days.

        Attribute changes or review activity. Omitting org_id searches the entire allowlist.
        For multiple organizations, org_ids lists only those with events on this page.
        Detail keys may be capped.
        """
        cursors = CursorCodec.for_context(ctx)
        page = await audit_reader.list_audit_events(
            settings.allowed_org_ids,
            org_id=org_id,
            actor=actor,
            events=events,
            time_from=time_from,
            time_to=time_to,
            offset=cursors.decode(cursor),
            limit=limit,
        )
        warnings: list[str] = []
        result_scope = (org_id,) if org_id is not None else settings.allowed_org_ids
        if len(result_scope) > 1:
            warnings.append(
                f"Searched all {len(result_scope)} allowed organizations. "
                "org_ids lists only organizations with events on this page."
            )
            result_scope = tuple(dict.fromkeys(event.org_id for event in page.items))
        details_partial = any(item.details_partial for item in page.items)
        if details_partial:
            warnings.append("one or more audit detail-key collections were capped")
        return ToolResult.build(
            data=page.items,
            org_ids=result_scope,
            partial=details_partial,
            warnings=tuple(warnings),
            next_cursor=cursors.encode(page.next_offset),
        )

    server.register(
        name="action1_list_audit_events",
        title="List Action1 audit events",
        annotations=READ_ONLY_TOOL_ANNOTATIONS,
        validate_request=typed_request_validator(_AuditWindow, validate_audit_window),
    )(list_audit_events)
