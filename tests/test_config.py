import pytest
from pydantic import ValidationError

from action1_mcp.config import Settings, load_settings
from action1_mcp.server import main


@pytest.mark.parametrize(
    "url", ["http://action1.example.test", "https://action1.example.test/api/3.0"]
)
def test_server_url_rejects_non_origins_before_client_construction(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate(
            {"url": url, "client_id": "synthetic-client", "client_secret": "synthetic-secret"}
        )


def test_environment_exposes_only_public_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ACTION1_MCP_URL", "https://app.eu.action1.com")
    monkeypatch.setenv("ACTION1_MCP_CLIENT_ID", "client@example.com")
    monkeypatch.setenv("ACTION1_MCP_CLIENT_SECRET", "secret")
    monkeypatch.setenv("ACTION1_MCP_ALLOWED_ORG_IDS", '["org-1"]')
    monkeypatch.setenv("ACTION1_MCP_REQUEST_TIMEOUT_SECONDS", "invalid")
    monkeypatch.setenv("ACTION1_MCP_GET_MAX_ATTEMPTS", "1")
    monkeypatch.setenv("ACTION1_MCP_ORGANIZATION_CACHE_TTL_SECONDS", "300")
    monkeypatch.setenv("ACTION1_MCP_UNKNOWN", "ignored")
    monkeypatch.setenv("UNRELATED_SETTING", "ignored")
    settings = load_settings()

    assert str(settings.url) == "https://app.eu.action1.com/"
    assert settings.allowed_org_ids == ("org-1",)
    assert settings.request_timeout_seconds == 30
    assert settings.get_max_attempts == 3
    assert settings.organization_cache_ttl_seconds == 30


@pytest.mark.parametrize(
    "overrides",
    [
        {"connect_timeout_seconds": 31},
        {"retry_base_delay_seconds": 3, "retry_max_delay_seconds": 2},
    ],
)
def test_settings_rejects_inconsistent_request_policy(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Settings.model_validate(
            {
                "url": "https://app.eu.action1.com",
                "client_id": "client@example.com",
                "client_secret": "secret",
                **overrides,
            }
        )


@pytest.mark.parametrize(
    ("changes", "diagnostics"),
    [
        (
            {"ACTION1_MCP_CLIENT_ID": None, "ACTION1_MCP_URL": None},
            ("ACTION1_MCP_CLIENT_ID: is required", "ACTION1_MCP_URL: is required"),
        ),
        (
            {
                "ACTION1_MCP_ALLOWED_ORG_IDS": '["org-1", "org-1"]',
                "ACTION1_MCP_CLIENT_ID": " ",
                "ACTION1_MCP_CLIENT_SECRET": " ",
            },
            (
                "ACTION1_MCP_ALLOWED_ORG_IDS: remove duplicate",
                "ACTION1_MCP_CLIENT_ID: must not be blank",
                "ACTION1_MCP_CLIENT_SECRET: must not be blank",
            ),
        ),
    ],
)
def test_entry_point_rejects_bad_environment_before_client_construction(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    changes: dict[str, str | None],
    diagnostics: tuple[str, ...],
) -> None:
    monkeypatch.setenv("ACTION1_MCP_URL", "https://app.eu.action1.com")
    monkeypatch.setenv("ACTION1_MCP_CLIENT_ID", "private-client-id")
    monkeypatch.setenv("ACTION1_MCP_CLIENT_SECRET", "private-secret")
    monkeypatch.setenv("ACTION1_MCP_ALLOWED_ORG_IDS", '["org-1"]')
    for name, value in changes.items():
        if value is None:
            monkeypatch.delenv(name)
        else:
            monkeypatch.setenv(name, value)

    def unexpected_client(*_args: object, **_kwargs: object) -> None:
        pytest.fail("API client must not be constructed for invalid configuration")

    monkeypatch.setattr("action1_mcp.server.create_server", unexpected_client)
    with pytest.raises(SystemExit) as exit_info:
        main()

    output = capsys.readouterr()
    assert exit_info.value.code == 2
    assert output.out == ""
    assert all(diagnostic in output.err for diagnostic in diagnostics)
    assert "private-client-id" not in output.err
    assert "private-secret" not in output.err
    assert "secret-marker" not in output.err
    assert "Traceback" not in output.err


@pytest.mark.parametrize("scope", [" org-1, org-2 ", '["org-1", "org-2"]'])
def test_environment_accepts_plain_organization_ids_and_json_arrays(
    monkeypatch: pytest.MonkeyPatch, scope: str
) -> None:
    monkeypatch.setenv("ACTION1_MCP_URL", "https://app.eu.action1.com")
    monkeypatch.setenv("ACTION1_MCP_CLIENT_ID", "synthetic-client")
    monkeypatch.setenv("ACTION1_MCP_CLIENT_SECRET", "synthetic-secret")
    monkeypatch.setenv("ACTION1_MCP_ALLOWED_ORG_IDS", scope)
    assert load_settings().allowed_org_ids == ("org-1", "org-2")
