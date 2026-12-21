"""Translate API 4.0 reads into the shared, validated read contracts."""

import re
from collections.abc import Callable, Mapping
from typing import Never, cast
from urllib.parse import unquote

from action1_mcp.exceptions import InvalidUpstreamResponse

type Query = Mapping[str, str | int | float | bool | None]

_SCHEDULE = re.compile(r"^/automations/schedules/([^/]+)(?:/([^/]+))?$")
_INSTANCE = re.compile(r"^/automations/instances/([^/]+)(?:/([^/]+))?$")
_VERSION = re.compile(r"^/software-repository/[^/]+/[^/]+/versions/[^/]+$")
_PACKAGE = re.compile(r"^/software-repository/[^/]+/[^/]+$")
_UPDATES = re.compile(r"^/updates/[^/]+$")
_ENDPOINT_UPDATES = re.compile(r"^/endpoints/managed/[^/]+/[^/]+/missing-updates$")
_AUTOMATION_FIELDS = ("name", "retry_minutes", "actions", "settings", "settings_timezone")
_VERSION_FIELDS = (
    "version",
    "release_date",
    "app_name_match",
    "install_type",
    "uninstall_app_name_match",
    "notes",
    "file_name",
    "success_exit_codes",
    "reboot_exit_codes",
    "os",
    "minimum_required_agent_version",
    "additional_actions",
    "allow_x86_x64_on_arm",
    "silent_install_switches",
    "silent_uninstall_switches",
)


def request_query(path: str, query: Query | None) -> Query | None:
    """Request schedule runtime evidence that v4 omits by default."""
    if _SCHEDULE.fullmatch(path):
        return {**(query or {}), "fields": "configuration,endpoints,status"}
    return query


def response_payload(path: str, payload: dict[str, object]) -> dict[str, object]:
    """Translate only known resource envelopes; report cells remain untouched."""
    if match := _SCHEDULE.fullmatch(path) or _INSTANCE.fullmatch(path):
        schedule = _SCHEDULE.fullmatch(path) is not None

        def automation(row: dict[str, object]) -> dict[str, object]:
            result = _flatten(row, "configuration", _AUTOMATION_FIELDS)
            if "configuration" in row:
                config = _object(row["configuration"])
                if "organization_id" in config and config["organization_id"] != unquote(match[1]):
                    _invalid()
                if "id" in config and config["id"] != row.get("id"):
                    _invalid()
            if schedule and "status" in row:
                result = _flatten(result, "status", ("last_run", "next_run"))
            return result

        return automation(payload) if match[2] is not None else _items(payload, automation)
    if _VERSION.fullmatch(path):
        return _version(payload)
    if _PACKAGE.fullmatch(path):
        return _package(payload)
    if _UPDATES.fullmatch(path) or _ENDPOINT_UPDATES.fullmatch(path):
        return _items(payload, _package)
    if path.startswith("/search/"):
        return _items(
            payload,
            lambda row: _package(row) if row.get("type") == "SoftwareRepositoryPackage" else row,
        )
    return payload


def _package(row: dict[str, object]) -> dict[str, object]:
    if row.get("versions") is None:
        return row
    return {**row, "versions": [_version(_object(item)) for item in _array(row["versions"])]}


def _version(row: dict[str, object]) -> dict[str, object]:
    result = _flatten(row, "configuration", _VERSION_FIELDS)
    if "configuration" in row:
        configuration = _object(row["configuration"])
        if "id" in configuration and configuration["id"] != row.get("id"):
            _invalid()
    result = _flatten(result, "eula", ("EULA_text", "EULA_accepted"))
    if isinstance(allow_arm := result.get("allow_x86_x64_on_arm"), bool):
        result = {**result, "allow_x86_x64_on_arm": "yes" if allow_arm else "no"}
    if result.get("security_severity") == "None":
        result = {**result, "security_severity": "Unspecified"}
    return result


def _flatten(row: dict[str, object], container: str, fields: tuple[str, ...]) -> dict[str, object]:
    if container not in row:
        return row
    nested = _object(row[container])
    result = dict(row)
    for field in fields:
        if field in nested:
            if field in row and row[field] != nested[field]:
                _invalid()
            result[field] = nested[field]
    return result


def _items(
    payload: dict[str, object], translate: Callable[[dict[str, object]], dict[str, object]]
) -> dict[str, object]:
    if "items" not in payload:
        return payload
    return {**payload, "items": [translate(_object(item)) for item in _array(payload["items"])]}


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        _invalid()
    return cast(dict[str, object], value)


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        _invalid()
    return cast(list[object], value)


def _invalid() -> Never:
    raise InvalidUpstreamResponse("Action1 v4 response does not match its read contract")
