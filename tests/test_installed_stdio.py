import json
import os
import subprocess
import sys
from pathlib import Path

import anyio
import pytest
from anyio.streams.buffered import BufferedByteReceiveStream
from mcp.types import CallToolResult, InitializeResult, ListToolsResult
from pydantic import BaseModel, JsonValue

from action1_mcp.mcp_models.context import OrganizationSummary
from action1_mcp.mcp_models.results import Completeness, ToolResult
from tests.support.server import EXPECTED_TOOL_NAMES


def test_stdio_fixture_allows_socketpair_but_rejects_ordinary_connections(tmp_path: Path) -> None:
    env = os.environ | {
        "PYTHONPATH": str(Path(__file__).parent / "stdio_mock"),
        "ACTION1_STDIO_EVIDENCE": str(tmp_path / "shutdown.txt"),
    }
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            """
import socket
import action1_mcp

left, right = socket.socketpair()
left.close()
right.close()
for method in ('connect', 'connect_ex'):
    with socket.socket() as client:
        client.settimeout(0.1)
        try:
            getattr(client, method)(('127.0.0.1', 1))
        except AssertionError:
            continue
        raise AssertionError('Ordinary socket connection was permitted')
""",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr


class RpcResponse(BaseModel):
    jsonrpc: str
    id: int
    result: dict[str, JsonValue]


@pytest.mark.anyio
async def test_installed_entry_point_serves_stdio_and_exits_cleanly(tmp_path: Path) -> None:
    project_root = Path(__file__).resolve().parents[1]
    executable = os.environ.get(
        "ACTION1_STDIO_EXECUTABLE",
        str(
            Path(sys.executable).parent / ("action1-mcp.exe" if os.name == "nt" else "action1-mcp")
        ),
    )
    evidence = tmp_path / "shutdown.txt"
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("ACTION1_") and name not in {"PYTHONPATH", "VIRTUAL_ENV"}
    } | {
        "PYTHONPATH": str(project_root / "tests" / "stdio_mock"),
        "ACTION1_STDIO_EVIDENCE": str(evidence),
        "ACTION1_MCP_URL": "https://app.eu.action1.com",
        "ACTION1_MCP_CLIENT_ID": "synthetic-client",
        "ACTION1_MCP_CLIENT_SECRET": "synthetic-secret",
        "ACTION1_MCP_ALLOWED_ORG_IDS": '["org-1"]',
    }
    with (tmp_path / "stderr.log").open("w+", encoding="utf-8") as stderr:
        with anyio.fail_after(30):
            async with await anyio.open_process(
                [executable], cwd=tmp_path, env=env, stderr=stderr
            ) as process:
                assert process.stdin is not None and process.stdout is not None
                stdout = BufferedByteReceiveStream(process.stdout)

                async def request(
                    request_id: int, method: str, params: dict[str, object]
                ) -> dict[str, JsonValue]:
                    assert process.stdin is not None
                    await process.stdin.send(
                        (
                            json.dumps(
                                {
                                    "jsonrpc": "2.0",
                                    "id": request_id,
                                    "method": method,
                                    "params": params,
                                }
                            )
                            + "\n"
                        ).encode()
                    )
                    response = RpcResponse.model_validate_json(
                        await stdout.receive_until(b"\n", 2_000_000)
                    )
                    assert response.id == request_id
                    return response.result

                initialized = InitializeResult.model_validate(
                    await request(
                        1,
                        "initialize",
                        {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "clientInfo": {"name": "installed-smoke", "version": "1"},
                        },
                    )
                )
                assert initialized.server_info.name == "Action1 MCP"
                assert initialized.protocol_version == "2025-06-18"
                await process.stdin.send(
                    b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
                )
                catalog = ListToolsResult.model_validate(await request(2, "tools/list", {}))
                assert tuple(tool.name for tool in catalog.tools) == EXPECTED_TOOL_NAMES
                result = CallToolResult.model_validate(
                    await request(
                        3,
                        "tools/call",
                        {
                            "name": "action1_list_organizations",
                            "arguments": {},
                        },
                    )
                )
                assert not result.is_error
                organizations = ToolResult[list[OrganizationSummary]].model_validate(
                    result.structured_content
                )
                assert organizations.org_ids == ("org-1",)
                assert organizations.completeness == Completeness.COMPLETE
                assert organizations.data == [
                    OrganizationSummary(id="org-1", name="Synthetic organization")
                ]
                denied = CallToolResult.model_validate(
                    await request(
                        4,
                        "tools/call",
                        {
                            "name": "action1_list_endpoints",
                            "arguments": {"org_id": "disallowed"},
                        },
                    )
                )
                assert denied.is_error
                await process.stdin.aclose()
                assert await process.wait() == 0
        stderr.seek(0)
        assert "Traceback" not in stderr.read()
    assert Path(evidence.read_text(encoding="utf-8")).resolve().is_relative_to(project_root / "src")
