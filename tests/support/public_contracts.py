"""Shared synthetic application test support."""

from pydantic import JsonValue

from action1_mcp.config import Settings
from tests.support.action1_client import make_settings


def settings() -> Settings:
    return make_settings().model_copy(update={"allowed_org_ids": ("org-1",)})


def assert_evidence(expected: JsonValue, actual: JsonValue) -> None:
    if isinstance(expected, dict):
        assert isinstance(actual, dict)
        for key, value in expected.items():
            assert_evidence(value, actual[key])
    elif isinstance(expected, list):
        assert isinstance(actual, list)
        assert len(actual) == len(expected)
        for expected_item, actual_item in zip(expected, actual, strict=True):
            assert_evidence(expected_item, actual_item)
    else:
        assert actual == expected
