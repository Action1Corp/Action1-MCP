"""Validate public discovery and evidence through MCP transport."""

import json
from importlib.metadata import version
from typing import cast

import anyio
import pytest
from jsonschema import Draft202012Validator
from jsonschema.protocols import Validator
from mcp import Client
from pydantic import HttpUrl, JsonValue, SecretStr

from action1_mcp.config import Settings
from action1_mcp.limits import MAX_CATALOG_BYTES
from action1_mcp.mcp_models.endpoints import InstalledSoftware
from action1_mcp.mcp_models.results import ToolResult
from action1_mcp.pagination import Page
from tests.support.public_contracts import (
    assert_evidence,
    settings,
)
from tests.support.server import (
    EXPECTED_TOOL_NAMES,
    DelayedContextReader,
    EndpointFixture,
    create_test_server,
)


def schema_validator(schema: dict[str, object]) -> Validator:
    return cast(Validator, Draft202012Validator(schema))


@pytest.mark.anyio
async def test_invalid_forms_are_rejected_by_discovery_and_before_readiness() -> None:
    invalid: dict[str, list[dict[str, JsonValue]]] = {
        "action1_list_endpoints": [{"limti": 1}],
        "action1_get_endpoint": [
            {"selection": {"kind": "id", "endpoint_id": "e", "endpoint_name": "name"}},
        ],
        "action1_list_missing_updates": [
            {"selection": {"scope": "endpoint", "endpoint_id": "e", "only_latest": "Yes"}},
        ],
    }
    context = DelayedContextReader()
    endpoints = EndpointFixture()
    async with Client(create_test_server(settings(), endpoints, context)) as client:
        await context.started.wait()
        catalog = await client.list_tools()
        tools = {tool.name: tool for tool in catalog.tools}
        with anyio.fail_after(3):
            for name, forms in invalid.items():
                validator = schema_validator(tools[name].input_schema)
                for arguments in forms:
                    assert not validator.is_valid(arguments), arguments
                    result = await client.call_tool(name, arguments)
                    assert result.is_error
                    assert_evidence(
                        {"error": {"operation": name, "code": "caller_input", "terminal": True}},
                        cast(JsonValue, result.structured_content),
                    )
            semantic_errors = [
                (
                    "action1_list_vulnerabilities",
                    {"remediation_days_min": 30, "remediation_days_max": 1},
                ),
                (
                    "action1_get_patch_readiness",
                    {"group_ids": ["group-1"], "deadline": "2026-10-06T23:59:59"},
                ),
            ]
            for name, arguments in semantic_errors:
                result = await client.call_tool(name, arguments)
                assert result.is_error
                assert_evidence(
                    {"error": {"operation": name, "code": "caller_input", "terminal": True}},
                    cast(JsonValue, result.structured_content),
                )
        context.release.set()
    assert endpoints.list_endpoints.await_count == 0


def paged_software_reader() -> EndpointFixture:
    reader = EndpointFixture()

    async def software(
        org_id: str, endpoint_id: str, *, offset: int = 0, **_options: int
    ) -> Page[InstalledSoftware]:
        await anyio.sleep(0)
        return Page(
            items=[InstalledSoftware(name=f"product-{offset}")],
            next_offset=offset + 1 if offset == 0 else None,
        )

    reader.list_installed_software.side_effect = software
    return reader


@pytest.mark.anyio
async def test_endpoint_distinguishes_omitted_software_from_an_empty_inventory() -> None:
    selection = {"kind": "id", "endpoint_id": "endpoint-1"}
    async with Client(create_test_server(settings(), EndpointFixture())) as client:
        omitted = await client.call_tool("action1_get_endpoint", {"selection": selection})
        checked = await client.call_tool(
            "action1_get_endpoint", {"selection": selection, "software": {}}
        )
    assert not omitted.is_error and not checked.is_error
    assert_evidence({"data": {"installed_software": None}}, omitted.structured_content)
    assert_evidence({"data": {"installed_software": []}}, checked.structured_content)


@pytest.mark.anyio
async def test_nested_software_cursor_preserves_affinity_and_allows_page_size_changes() -> None:
    reader = paged_software_reader()
    async with Client(create_test_server(settings(), reader)) as client:
        first = await client.call_tool(
            "action1_get_endpoint",
            {"selection": {"kind": "id", "endpoint_id": "e"}, "software": {"limit": 1}},
        )
        assert first.structured_content
        (warning,) = cast(list[str], first.structured_content["warnings"])
        assert "next_cursor" in warning and "software.cursor" in warning
        cursor = first.structured_content["next_cursor"]
        continued = await client.call_tool(
            "action1_get_endpoint",
            {
                "selection": {"kind": "id", "endpoint_id": "e"},
                "software": {"cursor": cursor, "limit": 2},
                "org_id": None,
            },
        )
        assert not continued.is_error
        assert cast(dict[str, object], continued.structured_content)["next_cursor"] is None
        changed = await client.call_tool(
            "action1_get_endpoint",
            {"selection": {"kind": "id", "endpoint_id": "other"}, "software": {"cursor": cursor}},
        )
        assert changed.is_error
    assert reader.list_installed_software.await_count == 2


@pytest.mark.anyio
async def test_concurrent_continuations_keep_their_request_identity() -> None:
    reader = paged_software_reader()
    tokens: dict[str, str] = {}
    async with Client(create_test_server(settings(), reader)) as client:

        async def collect(endpoint_id: str) -> None:
            arguments: dict[str, object] = {
                "selection": {"kind": "id", "endpoint_id": endpoint_id},
                "software": {"limit": 1},
            }
            first = await client.call_tool("action1_get_endpoint", arguments)
            assert not first.is_error
            token = cast(dict[str, object], first.structured_content)["next_cursor"]
            assert isinstance(token, str)
            tokens[endpoint_id] = token
            await anyio.sleep(0)
            continued = await client.call_tool(
                "action1_get_endpoint", {**arguments, "software": {"cursor": token, "limit": 2}}
            )
            assert not continued.is_error
            assert cast(dict[str, object], continued.structured_content)["next_cursor"] is None

        async with anyio.create_task_group() as group:
            group.start_soon(collect, "first")
            group.start_soon(collect, "second")
    assert len(set(tokens.values())) == 2
    assert reader.list_installed_software.await_count == 4


@pytest.mark.anyio
async def test_runtime_validates_concrete_results_after_discovery_compaction() -> None:
    invalid = {"data": [{"version": "1"}], "result_id": "r"}
    server = create_test_server(settings(), EndpointFixture())

    async def malformed_result() -> ToolResult[list[InstalledSoftware]]:
        return cast(ToolResult[list[InstalledSoftware]], invalid)

    server.add_tool(malformed_result, name="action1_test_result")
    async with Client(server) as client:
        catalog = await client.list_tools()
        tool = next(tool for tool in catalog.tools if tool.name == "action1_test_result")
        assert tool.output_schema is not None
        assert not schema_validator(tool.output_schema).is_valid(invalid)
        result = await client.call_tool(tool.name, {})
    assert result.is_error
    assert result.structured_content is None


@pytest.mark.anyio
async def test_input_feedback_identifies_declared_fields_and_allows_correction() -> None:
    context = DelayedContextReader()
    endpoints = EndpointFixture()
    async with Client(create_test_server(settings(), endpoints, context)) as client:
        await context.started.wait()
        with anyio.fail_after(3):
            rejected = await client.call_tool(
                "action1_list_endpoints", {"limit": 101, "org_id": "org-1"}
            )
        assert rejected.is_error
        error = cast(dict[str, JsonValue], rejected.structured_content)["error"]
        assert isinstance(error, dict)
        assert error["issues"] == [{"field": "limit", "requirement": "Maximum: 100."}]
        assert endpoints.list_endpoints.await_count == 0
        context.release.set()
        corrected = await client.call_tool("action1_list_endpoints", {"limit": 100})
    assert not corrected.is_error
    assert endpoints.list_endpoints.await_count == 1


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("action1_list_endpoints", {"limit": "secret-value"}),
        (
            "action1_get_endpoint",
            {"selection": {"kind": "id", "endpoint_id": "e", "secret-property": "secret-value"}},
        ),
    ],
)
async def test_validation_feedback_never_reflects_values_or_unknown_properties(
    name: str,
    arguments: dict[str, JsonValue],
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    async with Client(create_test_server(settings(), EndpointFixture())) as client:
        result = await client.call_tool(name, arguments)
    assert result.is_error
    error = cast(dict[str, JsonValue], result.structured_content)["error"]
    assert isinstance(error, dict)
    issues = error["issues"]
    assert isinstance(issues, list) and 1 <= len(issues) <= 5
    if name == "action1_get_endpoint":
        assert isinstance(issues[0], dict)
        assert issues[0]["field"] == "selection"
        assert "endpoint_id" in str(issues[0]["requirement"])
    captured = capsys.readouterr()
    exposed = str(result) + caplog.text + captured.out + captured.err
    assert "secret-value" not in exposed
    assert "secret-property" not in exposed


@pytest.mark.anyio
async def test_complete_read_only_catalog_is_discoverable_over_mcp() -> None:
    settings = Settings(
        url=HttpUrl("https://app.eu.action1.com"),
        client_id="client",
        client_secret=SecretStr("secret"),
        allowed_org_ids=("org-1",),
    )

    async with Client(create_test_server(settings, EndpointFixture())) as client:
        catalog = await client.list_tools()
        assert client.server_info is not None
        server_version = client.server_info.version
        assert client.instructions is not None
        assert client.instructions.strip()

    serialized_catalog = json.dumps(
        catalog.model_dump(mode="json", by_alias=True, exclude_none=True),
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode()
    assert len(catalog.tools) == len(EXPECTED_TOOL_NAMES)
    assert tuple(tool.name for tool in catalog.tools) == EXPECTED_TOOL_NAMES
    assert all(tool.name.startswith("action1_") for tool in catalog.tools)
    assert len(serialized_catalog) < MAX_CATALOG_BYTES
    assert catalog.ttl_ms == 300_000
    assert catalog.cache_scope == "private"
    assert server_version == version("action1-mcp")
    for tool in catalog.tools:
        assert tool.input_schema.get("additionalProperties") is False
        assert tool.output_schema is not None
        assert tool.output_schema.get("additionalProperties") is False
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False


def test_result_models_preserve_collection_invariants() -> None:
    from pydantic import ValidationError

    from action1_mcp.mcp_models.workflows import (
        FleetBrief,
        FleetOrganizationBrief,
        PatchCandidate,
        PatchReadiness,
        PatchTargets,
    )

    with pytest.raises(ValidationError):
        ToolResult(data=[], next_cursor="next", result_id="r")
    snapshot = FleetBrief(
        window_days=7,
        organizations=(FleetOrganizationBrief(org_id="org-1", timed_out=True),),
    )
    assert snapshot.partial and snapshot.timed_out
    assert snapshot.organizations[0].lower_bounds
    readiness = PatchReadiness(
        org_id="org-1",
        group_ids=("group-1",),
        deadline="2026-11-05T00:00:00Z",
        severity="Critical",
        candidates=(
            PatchCandidate(
                package_id="package-1",
                version_id="version-1",
                name="Unknown deadline",
                decision_state="ready",
                targets=PatchTargets(affected_ids=("e",)),
            ),
        ),
    )
    assert readiness.partial and readiness.candidates[0].evidence_partial
    assert PatchReadiness.model_validate_json(readiness.model_dump_json()) == readiness


@pytest.mark.anyio
async def test_schema_incompatible_scalars_are_rejected_before_reader_access() -> None:
    context = DelayedContextReader()
    reader = EndpointFixture()
    required_values: dict[str, JsonValue] = {
        "selection": {"scope": "organization"},
        "group_id": "group-1",
        "group_ids": ["group-1"],
        "org_ids": ["org-1"],
        "cve_id": "CVE-2026-1234",
        "package_id": "package-1",
        "version_id": "version-1",
        "report_id": "report-1",
        "parent_row_id": "row-1",
        "instance_id": "instance-1",
        "time_from": "2026-11-01_00-00-00",
        "time_to": "2026-11-02_00-00-00",
        "deadline": "2026-11-20T12:00:00Z",
    }
    limits_checked = 0
    async with Client(create_test_server(settings(), reader, context)) as client:
        await context.started.wait()
        catalog = await client.list_tools()
        with anyio.fail_after(10):
            for tool in catalog.tools:
                schema = tool.input_schema
                properties = cast(dict[str, dict[str, JsonValue]], schema["properties"])
                fields: list[tuple[str, list[JsonValue]]] = []
                for field, rule in properties.items():
                    options = rule.get("anyOf", [rule])
                    assert isinstance(options, list)
                    types = [option.get("type") for option in options if isinstance(option, dict)]
                    if "integer" in types:
                        fields.append((field, [True, "2", 1.5]))
                    elif "boolean" in types:
                        fields.append((field, ["false", 0]))
                if not fields:
                    continue
                required = cast(list[str], schema.get("required", []))
                baseline = {key: required_values[key] for key in required}
                validator = schema_validator(schema)
                assert validator.is_valid(baseline)
                for field, invalid_values in fields:
                    if field == "limit":
                        limits_checked += 1
                    for value in invalid_values:
                        arguments = {**baseline, field: value}
                        assert not validator.is_valid(arguments)
                        result = await client.call_tool(tool.name, arguments)
                        assert result.is_error
                        assert_evidence(
                            {
                                "error": {
                                    "code": "caller_input",
                                    "terminal": True,
                                    "issues": [{"field": field}],
                                }
                            },
                            cast(JsonValue, result.structured_content),
                        )
            endpoint_tool = next(
                tool for tool in catalog.tools if tool.name == "action1_get_endpoint"
            )
            for value in (True, "2", 1.5):
                arguments = {
                    "selection": {"kind": "id", "endpoint_id": "e"},
                    "software": {"limit": value},
                }
                assert not schema_validator(endpoint_tool.input_schema).is_valid(arguments)
                result = await client.call_tool("action1_get_endpoint", arguments)
                assert result.is_error
                assert_evidence(
                    {
                        "error": {
                            "code": "caller_input",
                            "terminal": True,
                            "issues": [{"field": "software.limit"}],
                        }
                    },
                    cast(JsonValue, result.structured_content),
                )
        assert reader.list_endpoints.await_count == 0
        assert reader.list_software_inventory.await_count == 0
        assert reader.list_installed_software.await_count == 0
        context.release.set()
        accepted = await client.call_tool("action1_list_endpoints", {"limit": 1.0})
        assert not accepted.is_error
        nullable = await client.call_tool(
            "action1_list_vulnerabilities",
            {
                "remediation_days_min": None,
                "remediation_days_max": None,
                "remediable": None,
            },
        )
        assert not nullable.is_error
    assert limits_checked == 18
    assert reader.list_endpoints.await_count == 1
    assert reader.list_software_inventory.await_count == 0
    assert reader.list_installed_software.await_count == 0
