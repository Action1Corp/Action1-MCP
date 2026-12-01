"""Application composition and command-line entry point."""

import sys
from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager
from importlib.metadata import version

from mcp.server import MCPServer
from mcp.server.caching import CacheHint

from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.audit import AuditAdapter, AuditReader
from action1_mcp.adapters.automations import AutomationAdapter, AutomationReader
from action1_mcp.adapters.context import ContextAdapter, ContextReader
from action1_mcp.adapters.endpoints import EndpointAdapter, EndpointReader
from action1_mcp.adapters.reports import ReportAdapter, ReportReader
from action1_mcp.adapters.updates import UpdateAdapter, UpdateReader
from action1_mcp.adapters.vulnerabilities import (
    VulnerabilityAdapter,
    VulnerabilityReader,
)
from action1_mcp.config import ConfigurationError, Settings, load_settings
from action1_mcp.mcp_contract import Action1MCPServer
from action1_mcp.mcp_tools.audit import register_audit_tool
from action1_mcp.mcp_tools.automations import register_automation_tools
from action1_mcp.mcp_tools.connection_info import register_connection_info_tool
from action1_mcp.mcp_tools.context import register_context_tools
from action1_mcp.mcp_tools.endpoints import register_endpoint_tools
from action1_mcp.mcp_tools.reports import register_report_tools
from action1_mcp.mcp_tools.scope import validate_scope
from action1_mcp.mcp_tools.updates import register_update_tools
from action1_mcp.mcp_tools.vulnerabilities import register_vulnerability_tools
from action1_mcp.mcp_tools.workflows import register_workflow_tools
from action1_mcp.readiness import ReadinessGate
from action1_mcp.scope import ProcessScope
from action1_mcp.workflows import OperationalWorkflowReader, OperationalWorkflowService

SERVER_DESCRIPTION = (
    "Read-only Action1 inventory, vulnerability, update, report, automation, audit, "
    "and bounded decision-evidence tools."
)
SERVER_INSTRUCTIONS = (
    "Read-only Action1 evidence: tools cannot deploy, approve or control operations, or refresh "
    "or export reports. Changes require a separate authorized system.\n\n"
    "Use action1_get_connection_info when configured scope is unknown. Omit org_id only with one "
    "allowed organization unless the tool states otherwise. Resolve stable IDs before "
    "investigation. For a sample or any one object, choose a discovered object and identify it; "
    "clarify ambiguous exact targets.\n\n"
    "Reports contain saved Action1 rows; fleet briefs compute cross-source risk. Summaries use one "
    "bounded page. Broad inventory does not authorize extra pages or related collections; ask "
    "before expanding. Agreed exhaustive reads use next_cursor with the same tool, IDs, scope and "
    "filters; null means no continuation. Never repeat an identical successful call. Correct input "
    "before retrying; stop a route after a terminal source failure.\n\n"
    "Preserve warnings and distinguish unknown, stale, offline, partial, lower-bound, timed-out "
    "and unpatchable evidence. Collection completeness does not prove complete source evidence. "
    "Unknown totals are not zero; retrieved_at is assembly time, not source freshness. Missing "
    "evidence proves neither health, safety, compliance nor success; temporal comparison does not "
    "establish cause.\n\n"
    "Name unavailable inventory update/vulnerability signals. If a requested follow-up fails, "
    "preserve earlier evidence and end with the tool name and minimal scoped JSON for a later "
    "verification read; do not execute it."
)
TOOL_CATALOG_CACHE_MS = 300_000


def create_server(
    settings: Settings,
    *,
    endpoint_reader: EndpointReader | None = None,
    context_reader: ContextReader | None = None,
    update_reader: UpdateReader | None = None,
    vulnerability_reader: VulnerabilityReader | None = None,
    report_reader: ReportReader | None = None,
    automation_reader: AutomationReader | None = None,
    audit_reader: AuditReader | None = None,
    workflow_reader: OperationalWorkflowReader | None = None,
) -> MCPServer[object]:
    """Create an MCP server containing all enabled feature modules."""
    transport: Action1Transport | None = None
    if any(
        reader is None
        for reader in (
            endpoint_reader,
            context_reader,
            update_reader,
            vulnerability_reader,
            report_reader,
            automation_reader,
            audit_reader,
        )
    ):
        transport = Action1Transport(settings)
    if endpoint_reader is None:
        assert transport is not None
        endpoint_reader = EndpointAdapter(transport)
    if context_reader is None:
        assert transport is not None
        context_reader = ContextAdapter(transport, settings)
    if update_reader is None:
        assert transport is not None
        update_reader = UpdateAdapter(transport)
    if vulnerability_reader is None:
        assert transport is not None
        vulnerability_reader = VulnerabilityAdapter(transport)
    if report_reader is None:
        assert transport is not None
        report_reader = ReportAdapter(transport, settings)
    if automation_reader is None:
        assert transport is not None
        automation_reader = AutomationAdapter(transport)
    if audit_reader is None:
        assert transport is not None
        audit_reader = AuditAdapter(transport)
    if workflow_reader is None:
        workflow_reader = OperationalWorkflowService(
            endpoint_reader,
            vulnerability_reader,
            update_reader,
            automation_reader,
        )
    scope = ProcessScope(settings)
    ready_context = context_reader

    async def validate_readiness() -> None:
        scope.resolve(await ready_context.validate_readiness())

    readiness = ReadinessGate(validate_readiness)

    @asynccontextmanager
    async def lifespan(_server: MCPServer[object]) -> AsyncGenerator[object]:
        async with AsyncExitStack() as cleanup:
            if transport is not None:
                cleanup.push_async_callback(transport.close)
            await cleanup.enter_async_context(readiness.running())
            yield object()

    server = Action1MCPServer(
        "Action1 MCP",
        validate_scope=lambda name, arguments: validate_scope(name, arguments, scope),
        description=SERVER_DESCRIPTION,
        instructions=SERVER_INSTRUCTIONS,
        version=version("action1-mcp"),
        readiness=readiness,
        discover_scope=scope.automatic,
        lifespan=lifespan,
        log_level="WARNING",
        cache_hints={"tools/list": CacheHint(ttl_ms=TOOL_CATALOG_CACHE_MS, scope="private")},
    )
    register_connection_info_tool(server, scope)
    register_context_tools(server, context_reader, scope)
    register_endpoint_tools(server, endpoint_reader, scope)
    register_update_tools(server, update_reader, scope)
    register_vulnerability_tools(server, vulnerability_reader, scope)
    register_report_tools(server, report_reader, scope)
    register_automation_tools(server, automation_reader, scope)
    register_audit_tool(server, audit_reader, scope)
    register_workflow_tools(server, workflow_reader, scope)
    return server


def main() -> None:
    """Load process configuration and serve MCP requests over standard I/O."""
    try:
        settings = load_settings()
    except ConfigurationError as error:
        print(f"Action1 MCP configuration error: {error}", file=sys.stderr)
        raise SystemExit(2) from None
    create_server(settings).run(transport="stdio")
