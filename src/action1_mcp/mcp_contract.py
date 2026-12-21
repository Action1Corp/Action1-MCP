"""Small, strict MCP boundary around the upstream SDK server."""

import logging
from collections.abc import Callable, Mapping
from functools import wraps
from typing import Any, cast

from mcp.server import MCPServer
from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.mcpserver.context import Context
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from mcp.shared.exceptions import MCPError
from mcp.types import (
    UNSUPPORTED_PROTOCOL_VERSION,
    CallToolResult,
    InitializeRequestParams,
    InputRequiredResult,
    TextContent,
    Tool,
    ToolAnnotations,
)
from mcp.types.version import (
    HANDSHAKE_PROTOCOL_VERSIONS,
    MODERN_PROTOCOL_VERSIONS,
    is_version_at_least,
)
from pydantic import JsonValue, ValidationError

from action1_mcp.exceptions import Action1MCPError, InvalidUpstreamResponse, OversizedPage
from action1_mcp.failure_disposition import failure_disposition
from action1_mcp.limits import TEXT_EVIDENCE
from action1_mcp.mcp_cursors import CursorCodec, cursor_values
from action1_mcp.mcp_models.context import Action1ConnectionInfo
from action1_mcp.mcp_models.inputs import InputIssue
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.mcp_output import bounded_result
from action1_mcp.mcp_tools.validation import (
    CallerInputError,
    RequestValidator,
    ToolFunction,
    declared_input_issue,
    validation_issues,
)
from action1_mcp.pagination import StaleContinuation
from action1_mcp.readiness import ReadinessGate

_STATIC_TOOL_NAMES = frozenset({"action1_get_connection_info"})
_AUTHENTICATION_RECOVERY = (
    "Ask the user to verify or update client_id and client_secret in their local MCP "
    "configuration, then restart the MCP server and reconnect. "
    "Do not ask the user to paste credentials into chat."
)
STRUCTURED_HANDSHAKE_VERSIONS = tuple(
    version for version in HANDSHAKE_PROTOCOL_VERSIONS if is_version_at_least(version, "2025-06-18")
)
SUPPORTED_PROTOCOL_VERSIONS = (*STRUCTURED_HANDSHAKE_VERSIONS, *MODERN_PROTOCOL_VERSIONS)
logger = logging.getLogger(__name__)


class _RejectedRequest(Exception):
    pass


class Action1MCPServer(MCPServer[object]):
    """Enforce the caller-visible Action1 MCP contract in one place."""

    def __init__(
        self,
        *args: Any,
        readiness: ReadinessGate,
        discover_scope: bool = False,
        validate_scope: Callable[[str, Mapping[str, object]], None],
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._readiness = readiness
        self._discover_scope = discover_scope
        self._validate_scope = validate_scope
        self.middleware.append(self._enforce_protocol)

    async def _enforce_protocol(
        self, ctx: ServerRequestContext[object, object], call_next: CallNext
    ) -> HandlerResult:
        """Check protocol support and select the request's evidence format.

        Added 2026-12-16 because Claude Desktop Chat drops local structuredContent
        (https://github.com/anthropics/claude-ai-mcp/issues/563). Once all supported
        Chat versions can read results and resume with next_cursor from structuredContent
        alone, remove the claude-ai check, TEXT_EVIDENCE, the JSON text fallback,
        dual-copy page sizing and fallback-specific tests. Keep the final result byte limit.
        """
        initializing = ctx.method == "initialize"
        requested = (
            InitializeRequestParams.model_validate(ctx.params or {}, by_name=False).protocol_version
            if initializing
            else ctx.protocol_version
        )
        accepted = (
            requested in STRUCTURED_HANDSHAKE_VERSIONS
            if initializing
            else requested in SUPPORTED_PROTOCOL_VERSIONS
        )
        if not accepted:
            raise MCPError(
                code=UNSUPPORTED_PROTOCOL_VERSION,
                message="Unsupported MCP protocol version",
                data={"supported": list(SUPPORTED_PROTOCOL_VERSIONS)},
            )
        if not initializing and ctx.session.client_capabilities is not None:
            self._readiness.accept_protocol()
        client = ctx.session.client_params
        with TEXT_EVIDENCE.set(client is not None and client.client_info.name == "claude-ai"):
            result = await call_next(ctx)
        if initializing:
            self._readiness.accept_protocol()
        return result

    def register(
        self,
        *,
        name: str,
        title: str | None = None,
        annotations: ToolAnnotations | None = None,
        validate_request: RequestValidator | None = None,
    ) -> Callable[[ToolFunction], ToolFunction]:
        """Register one typed SDK tool behind the shared Action1 execution boundary."""

        def decorate(fn: ToolFunction) -> ToolFunction:
            @wraps(fn)
            async def guarded(**arguments: Any) -> Any:
                context = next(
                    (
                        cast(Context[object, object], value)
                        for value in arguments.values()
                        if isinstance(value, Context)
                    ),
                    None,
                )
                public = {
                    key: value for key, value in arguments.items() if not isinstance(value, Context)
                }
                with CursorCodec.bind_call(name, public, context):
                    try:
                        if context is not None:
                            for cursor in cursor_values(public):
                                try:
                                    CursorCodec.for_context(context).validate(
                                        cursor, tool_name=name
                                    )
                                except ValueError:
                                    raise CallerInputError("invalid continuation") from None
                        if validate_request is not None:
                            validate_request(public)
                        if self._discover_scope:
                            await self._readiness.wait()
                        self._validate_scope(name, public)
                    except CallerInputError as error:
                        raise _RejectedRequest from error
                    if not self._discover_scope and name not in _STATIC_TOOL_NAMES:
                        await self._readiness.wait()
                    try:
                        evidence = await fn(**arguments)
                        if isinstance(evidence, ToolResult | Action1ConnectionInfo):
                            return bounded_result(
                                name, cast(ToolResult[object] | Action1ConnectionInfo, evidence)
                            )
                        return evidence
                    except OversizedPage as error:
                        if name not in {"action1_list_endpoints", "action1_list_group_members"}:
                            raise
                        return _failure_result(
                            name,
                            error,
                            recovery=(
                                "For a new request use a smaller limit with the same filters "
                                "and cursor, if any."
                            ),
                        )
                    except ValidationError:
                        raise InvalidUpstreamResponse(
                            "Action1 evidence exceeds its public contract"
                        ) from None

            super(Action1MCPServer, self).add_tool(
                guarded, name=name, title=title, annotations=annotations
            )
            return fn

        return decorate

    async def list_tools(self) -> list[Tool]:
        """Publish strict inputs and concrete schemas derived from runtime models."""
        tools = await super().list_tools()
        result: list[Tool] = []
        for tool in tools:
            input_schema = _compact_schema(tool.input_schema, output=False)
            input_schema["additionalProperties"] = False
            output_schema = tool.output_schema
            if output_schema is not None:
                output_schema = _compact_schema(output_schema, output=True)
            result.append(
                tool.model_copy(
                    update={
                        "input_schema": input_schema,
                        "output_schema": output_schema,
                    }
                )
            )
        return result

    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[object, Any] | None = None,
    ) -> CallToolResult | InputRequiredResult:
        """Reject unknown inputs and expose only anticipated failure details."""
        tool = await self._find_tool(name)
        operation = name if tool is not None else "unknown_tool"
        try:
            if tool is not None:
                properties = tool.input_schema.get("properties", {})
                declared: frozenset[str] = (
                    frozenset(cast(Mapping[str, object], properties))
                    if isinstance(properties, Mapping)
                    else frozenset[str]()
                )
                if set(arguments) - declared:
                    result = _failure_result(
                        operation,
                        CallerInputError(),
                        (declared_input_issue(tool.input_schema, (), "extra_forbidden"),),
                    )
                    assert result is not None
                    return result
            return await super().call_tool(name, arguments, context)
        except (ToolError, Action1MCPError, CallerInputError) as error:
            cause = error.__cause__ if isinstance(error, ToolError) else error
            issues: tuple[InputIssue, ...] = ()
            if not isinstance(cause, Exception):
                cause = error
            if tool is None or isinstance(cause, _RejectedRequest):
                cause = CallerInputError()
            elif isinstance(cause, ValidationError) and not isinstance(error, UnexpectedToolError):
                issues = validation_issues(tool.input_schema, cause)
                cause = CallerInputError()
            elif isinstance(cause, StaleContinuation):
                issues = (
                    InputIssue(
                        field="cursor", requirement="Source changed; restart without cursor."
                    ),
                )
                cause = CallerInputError()
            elif isinstance(cause, CallerInputError):
                return _unexpected_failure_result(operation, cause)
            result = _failure_result(operation, cause, issues)
            if result is not None:
                return result
            return _unexpected_failure_result(operation, cause)

    async def _find_tool(self, name: str) -> Tool | None:
        for tool in await super().list_tools():
            if tool.name == name:
                return tool
        return None


def _unexpected_failure_result(operation: str, error: Exception) -> CallToolResult:
    logger.error(
        "Unexpected Action1 tool failure",
        extra={"operation": operation, "error_category": type(error).__name__},
    )
    return CallToolResult(
        content=[TextContent(type="text", text=f"Error executing tool {operation}")],
        is_error=True,
    )


def _compact_schema(schema: dict[str, JsonValue], *, output: bool) -> dict[str, JsonValue]:
    """Remove redundant presentation metadata without weakening evidence types."""
    result: dict[str, JsonValue] = {}
    for key, value in schema.items():
        if key == "title" or (output and key in {"default", "examples"}):
            continue
        if key == "description" and "properties" in schema:
            continue
        if key in {"properties", "$defs"}:
            result[key] = {
                name: _compact_schema(child, output=output)
                for name, child in cast(dict[str, dict[str, JsonValue]], value).items()
            }
        elif isinstance(value, dict):
            result[key] = _compact_schema(value, output=output)
        elif isinstance(value, list):
            result[key] = [
                _compact_schema(child, output=output) if isinstance(child, dict) else child
                for child in value
            ]
        else:
            result[key] = value
    return result


def _failure_result(
    operation: str,
    error: Exception,
    issues: tuple[InputIssue, ...] = (),
    *,
    recovery: str | None = None,
) -> CallToolResult | None:
    disposition = failure_disposition(error)
    if disposition is None:
        return None
    error_details: dict[str, JsonValue] = {
        "operation": operation,
        "code": disposition.category,
        **disposition.model_dump(exclude_none=True, exclude={"category"}),
    }
    if issues:
        error_details["issues"] = [issue.model_dump(mode="json") for issue in issues]
    if disposition.category == "authentication":
        error_details["recovery"] = _AUTHENTICATION_RECOVERY
    elif recovery:
        error_details["recovery"] = recovery
    message = _failure_message(disposition.category, error_details)
    if issues:
        message += " " + " ".join(f"{issue.field}: {issue.requirement}" for issue in issues)
    return CallToolResult(
        content=[TextContent(type="text", text=message)],
        structured_content={"error": error_details},
        is_error=True,
    )


def _failure_message(category: str, details: Mapping[str, object]) -> str:
    if category == "caller_input":
        return (
            "The request arguments do not satisfy this tool's contract. "
            "Change them before retrying."
        )
    if category == "authentication":
        return (
            "Action1 rejected the configured credentials. Do not retry unchanged. "
            + _AUTHENTICATION_RECOVERY
        )
    if category == "authorization":
        return "Action1 denied this operation. Do not retry unchanged."
    if category == "not_found":
        return (
            "The requested Action1 object was not found in the allowed scope. "
            "Do not retry unchanged."
        )
    if category == "ambiguous":
        return "The name matches multiple Action1 objects. Retry with an exact ID."
    if category == "upstream_request":
        return "Action1 rejected this request. Do not retry unchanged."
    if category == "upstream_contract":
        if "recovery" in details:
            return f"Action1 page exceeded the response size limit. {details['recovery']}"
        return "The MCP server could not validate Action1's response. Do not retry unchanged."
    if category == "rate_limited":
        retry_after = details.get("retry_after")
        if isinstance(retry_after, float):
            return f"Action1 rate limited this request. Retry after {retry_after:g} seconds."
        return "Action1 rate limited this request. A bounded retry may succeed."
    if category == "upstream_unavailable":
        return "Action1 is temporarily unavailable. A bounded retry may succeed."
    return "Action1 readiness validation failed. Do not retry unchanged."
