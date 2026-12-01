"""One bounded structured evidence representation for supported MCP clients."""

from mcp.types import CallToolResult, TextContent

from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.limits import (
    MAX_EVIDENCE_MEMBERS,
    MAX_EVIDENCE_TEXT,
    MAX_RESULT_BYTES,
    MAX_SUMMARY_BYTES,
    validate_structure,
)
from action1_mcp.mcp_models.context import Action1ConnectionInfo
from action1_mcp.mcp_models.results import ToolResult

MAX_SUMMARY_SCOPE_CHARACTERS = 128


def bounded_result[T](
    operation: str, evidence: ToolResult[T] | Action1ConnectionInfo
) -> CallToolResult:
    """Keep evidence values explicit and replace the SDK's full JSON text mirror."""
    structured = evidence.model_dump(mode="json", by_alias=True)
    if isinstance(evidence, ToolResult):
        scope = (
            ", ".join(evidence.org_ids)
            if evidence.org_ids
            and sum(len(item) for item in evidence.org_ids) <= MAX_SUMMARY_SCOPE_CHARACTERS
            else f"{len(evidence.org_ids)} organizations; see org_ids"
        )
        continuation = "available via next_cursor" if evidence.next_cursor else "unavailable"
        summary = (
            f"{operation}: result {evidence.result_id}; scope {scope}; "
            f"{evidence.completeness.value}; "
            f"continuation {continuation}."
        )
    else:
        summary = f"{operation}: configured connection scope; complete; no continuation."
    result = CallToolResult(
        content=[TextContent(type="text", text=summary)], structured_content=structured
    )
    if (
        len(summary.encode()) > MAX_SUMMARY_BYTES
        or len(result.model_dump_json(by_alias=True, exclude_none=True).encode()) > MAX_RESULT_BYTES
    ):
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
