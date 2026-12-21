"""One bounded structured evidence representation for supported MCP clients."""

from mcp.types import CallToolResult, TextContent

from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.limits import (
    MAX_EVIDENCE_MEMBERS,
    MAX_EVIDENCE_TEXT,
    MAX_RESULT_BYTES,
    MAX_SUMMARY_BYTES,
    TEXT_EVIDENCE,
    validate_structure,
)
from action1_mcp.mcp_models.context import Action1ConnectionInfo
from action1_mcp.mcp_models.results import ToolResult


def bounded_result[T](
    operation: str, evidence: ToolResult[T] | Action1ConnectionInfo
) -> CallToolResult:
    """Return the same evidence in text for clients that drop structured content."""
    structured = evidence.model_dump(mode="json", by_alias=True)
    if TEXT_EVIDENCE.get():
        summary = evidence.model_dump_json(by_alias=True)
    elif isinstance(evidence, ToolResult):
        continuation = "available via next_cursor" if evidence.next_cursor else "unavailable"
        summary = (
            f"{operation}: result {evidence.result_id}; see org_ids and warnings for scope; "
            f"{evidence.completeness.value}; "
            f"continuation {continuation}."
        )
    else:
        state = "partial; continue with next_cursor" if evidence.next_cursor else "complete"
        summary = f"{operation}: configured connection scope; {state}."
    result = CallToolResult(
        content=[TextContent(type="text", text=summary)], structured_content=structured
    )
    if (not TEXT_EVIDENCE.get() and len(summary.encode()) > MAX_SUMMARY_BYTES) or len(
        result.model_dump_json(by_alias=True, exclude_none=True).encode()
    ) > MAX_RESULT_BYTES:
        raise InvalidUpstreamResponse("MCP result exceeds its byte budget")
    try:
        validate_structure(
            structured,
            text_limit=MAX_EVIDENCE_TEXT,
            member_limit=MAX_EVIDENCE_MEMBERS,
        )
    except ValueError:
        raise InvalidUpstreamResponse("MCP evidence exceeds its field budget") from None
    return result
