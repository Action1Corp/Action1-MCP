import io
import json
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import HttpUrl

from action1_mcp.cli import main
from action1_mcp.config import ConfigurationError, load_settings
from action1_mcp.local_credentials import (
    read_configuration,
)


class MemoryCredentials:
    def __init__(self) -> None:
        self.value: str | None = None

    def get_password(self, service: str, username: str) -> str | None:
        return self.value

    def set_password(self, service: str, username: str, password: str) -> None:
        self.value = password

    def delete_password(self, service: str, username: str) -> None:
        self.value = None


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def credentials(monkeypatch: pytest.MonkeyPatch) -> MemoryCredentials:
    import os

    for name in tuple(os.environ):
        if name.upper().startswith("ACTION1_MCP_"):
            monkeypatch.delenv(name)
    store = MemoryCredentials()
    monkeypatch.setattr("action1_mcp.local_credentials._native_backend", lambda: store)
    return store


def saved_values() -> dict[str, object]:
    return {
        "url": "https://app.eu.action1.com/",
        "client_id": "synthetic-client",
        "client_secret": "synthetic-secret",
        "allowed_org_ids": ["org-1"],
    }


def terminal_setup(
    monkeypatch: pytest.MonkeyPatch,
    *,
    scope: str = "org-1",
    url: str = "https://app.eu.action1.com",
    credential_inputs: tuple[str, ...] = ("synthetic-client", "synthetic-secret"),
) -> None:
    monkeypatch.setattr("sys.stdin", Terminal(url + "\n" + scope + "\n\n"))
    secrets: Iterator[str] = iter(credential_inputs)

    def hidden_input(prompt: str, **_kwargs: object) -> str:
        print(prompt, end="", file=sys.stderr)
        return next(secrets)

    monkeypatch.setattr("action1_mcp.cli.getpass", hidden_input)


def test_configure_saves_a_complete_profile_for_host_independent_startup(
    credentials: MemoryCredentials,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    credentials.value = '{"client_secret":"discarded-secret"}'
    terminal_setup(
        monkeypatch,
        url="http://example.test\nhttps://app.eu.action1.com",
        credential_inputs=("", "synthetic-client", " ", "synthetic-secret"),
        scope="all\norg-1\norg-1",
    )
    main(["configure"])
    settings = load_settings()
    assert str(settings.url) == "https://app.eu.action1.com/"
    assert settings.client_id == "synthetic-client"
    assert settings.client_secret.get_secret_value() == "synthetic-secret"
    assert settings.allowed_org_ids == ("org-1",)
    assert credentials.value is not None
    assert json.loads(credentials.value) == saved_values()
    output = capsys.readouterr()
    assert output.out == ""
    assert "saved" in output.err.lower()
    assert "synthetic-client" not in output.err
    assert "synthetic-secret" not in output.err
    assert "discarded-secret" not in output.err
    assert "Saved settings are invalid" in output.err
    assert "ACTION1_MCP_URL" in output.err
    assert "ACTION1_MCP_CLIENT_ID: must not be blank" in output.err
    assert "ACTION1_MCP_CLIENT_SECRET: must not be blank" in output.err
    assert "replace the reserved all scope" in output.err
    assert "remove duplicate organization IDs" in output.err


@pytest.mark.parametrize("saved_credential", ["synthetic-credential", "12345678"])
def test_configure_keeps_saved_values_on_enter_with_credentials_masked(
    credentials: MemoryCredentials,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    saved_credential: str,
) -> None:
    client_id = f"api-key-{saved_credential}@action1.com"
    secret = "synthetic-secret-Z9Q7" if len(saved_credential) > 8 else "S3cr3t!"
    values = saved_values() | {"client_id": client_id, "client_secret": secret}
    credentials.value = json.dumps(values)
    terminal_setup(monkeypatch, url="", scope="", credential_inputs=("", ""))
    main(["configure"])
    assert credentials.value is not None
    assert json.loads(credentials.value) == values
    output = capsys.readouterr()
    assert output.out == ""
    assert "https://app.eu.action1.com/" in output.err
    assert "Current organization IDs: org-1" in output.err
    mask = "********tial" if saved_credential == "synthetic-credential" else "********"
    assert f"Client ID [api-key-{mask}@action1.com; Enter to keep]" in output.err
    assert "Client secret [saved; Enter to keep]" in output.err
    assert secret[-4:] not in output.err
    assert saved_credential not in output.err


def test_configure_replaces_selected_values_and_can_clear_saved_scope(
    credentials: MemoryCredentials, monkeypatch: pytest.MonkeyPatch
) -> None:
    credentials.value = json.dumps(saved_values())
    terminal_setup(
        monkeypatch,
        url="https://app.us.action1.com",
        credential_inputs=("", "replacement-secret"),
        scope="-",
    )
    main(["configure"])
    settings = load_settings()
    assert str(settings.url) == "https://app.us.action1.com/"
    assert settings.client_id == "synthetic-client"
    assert settings.client_secret.get_secret_value() == "replacement-secret"
    assert settings.allowed_org_ids == ()


@pytest.mark.parametrize(
    ("options", "stdin", "scope"),
    [
        (
            ["--client-secret", "option-secret", "--org-id", " org-2 ", "--org-id", "org-3"],
            "",
            ["org-2", "org-3"],
        ),
        (["--client-secret-stdin"], "option-secret\n", []),
    ],
)
def test_configure_options_replace_settings_without_prompts_or_saved_defaults(
    credentials: MemoryCredentials,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    stdin: str,
    scope: list[str],
) -> None:
    credentials.value = json.dumps(saved_values())
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    monkeypatch.setenv("ACTION1_MCP_URL", "https://ignored.example.test")

    def unexpected() -> None:
        pytest.fail("Explicit configure options must not read saved settings")

    monkeypatch.setattr("action1_mcp.cli.read_configuration", unexpected)
    main(
        [
            "configure",
            "--url",
            "https://options.example.test",
            "--client-id",
            "option-client",
            *options,
        ]
    )
    assert credentials.value is not None
    assert json.loads(credentials.value) == {
        "url": "https://options.example.test/",
        "client_id": "option-client",
        "client_secret": "option-secret",
        "allowed_org_ids": scope,
    }
    output = capsys.readouterr()
    assert output.out == ""
    assert "saved" in output.err.lower()
    assert "option-secret" not in output.err
    assert "option-client" not in output.err


@pytest.mark.parametrize(
    ("options", "diagnostics"),
    [
        (
            ["--url", "http://private.example.test", "--client-id", "private-client"],
            ["ACTION1_MCP_URL", "ACTION1_MCP_CLIENT_SECRET: is required"],
        ),
        (["--unknown", "private-secret"], ["configure --help"]),
    ],
)
def test_invalid_configure_options_preserve_saved_settings_and_sanitize_errors(
    credentials: MemoryCredentials,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    options: list[str],
    diagnostics: list[str],
) -> None:
    credentials.value = json.dumps(saved_values())
    before = credentials.value
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(SystemExit) as result:
        main(["configure", *options])
    assert result.value.code == 2
    assert credentials.value == before
    output = capsys.readouterr()
    assert output.out == ""
    assert all(diagnostic in output.err for diagnostic in diagnostics)
    assert "private" not in output.err
    assert "Traceback" not in output.err


def test_invalid_server_url_preserves_saved_settings_without_exposing_input(
    credentials: MemoryCredentials,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    credentials.value = json.dumps(saved_values())
    before = credentials.value
    url = HttpUrl.build(
        scheme="https", host="example.test", username="synthetic-user", password="private-value"
    )
    monkeypatch.setattr("sys.stdin", Terminal(str(url) + "\n"))

    def unexpected_credentials(*_args: object, **_kwargs: object) -> str:
        pytest.fail("Invalid server URL must be corrected before requesting credentials")

    monkeypatch.setattr("action1_mcp.cli.getpass", unexpected_credentials)
    with pytest.raises(SystemExit) as result:
        main(["configure"])
    assert result.value.code == 130
    assert credentials.value == before
    output = capsys.readouterr()
    assert output.out == ""
    assert "ACTION1_MCP_URL" in output.err
    assert "private-value" not in output.err


def test_setup_collects_organization_ids_from_individual_entries_and_pasted_lists(
    credentials: MemoryCredentials, monkeypatch: pytest.MonkeyPatch
) -> None:
    terminal_setup(monkeypatch, scope=" org-1 \norg-2, org-3")
    main(["configure"])
    assert load_settings().allowed_org_ids == ("org-1", "org-2", "org-3")


def test_unfinished_organization_entry_preserves_saved_settings(
    credentials: MemoryCredentials, monkeypatch: pytest.MonkeyPatch
) -> None:
    credentials.value = json.dumps(saved_values())
    before = credentials.value
    terminal_setup(monkeypatch)
    monkeypatch.setattr("sys.stdin", Terminal("https://app.eu.action1.com\norg-2\n"))
    with pytest.raises(SystemExit) as result:
        main(["configure"])
    assert result.value.code == 130
    assert credentials.value == before


def test_environment_is_a_complete_source_and_never_reads_the_store(
    credentials: MemoryCredentials, monkeypatch: pytest.MonkeyPatch
) -> None:
    credentials.value = json.dumps(saved_values())

    def unavailable() -> None:
        pytest.fail("Environment configuration must not access credential storage")

    monkeypatch.setattr("action1_mcp.local_credentials._native_backend", unavailable)
    monkeypatch.setenv("ACTION1_MCP_URL", "https://app.au.action1.com")
    with pytest.raises(ConfigurationError, match="ACTION1_MCP_CLIENT_ID: is required"):
        load_settings()
    monkeypatch.setenv("ACTION1_MCP_CLIENT_ID", "environment-client")
    monkeypatch.setenv("ACTION1_MCP_CLIENT_SECRET", "environment-secret")
    settings = load_settings()
    assert str(settings.url) == "https://app.au.action1.com/"
    assert settings.client_id == "environment-client"
    assert settings.allowed_org_ids == ()


def test_case_insensitive_environment_selection_does_not_borrow_stored_values(
    credentials: MemoryCredentials, monkeypatch: pytest.MonkeyPatch
) -> None:
    credentials.value = json.dumps(saved_values())
    monkeypatch.setenv("action1_mcp_url", "https://app.eu.action1.com")
    with pytest.raises(ConfigurationError, match="ACTION1_MCP_CLIENT_ID: is required"):
        load_settings()


def test_setup_requires_a_terminal_and_interruption_preserves_the_saved_configuration(
    credentials: MemoryCredentials,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    credentials.value = json.dumps(saved_values())
    before = credentials.value
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(SystemExit) as result:
        main(["configure"])
    assert result.value.code == 2
    assert credentials.value == before
    terminal_setup(monkeypatch)

    def interrupt(*_args: object, **_kwargs: object) -> str:
        raise KeyboardInterrupt

    monkeypatch.setattr("action1_mcp.cli.getpass", interrupt)
    with pytest.raises(SystemExit) as result:
        main(["configure"])
    assert result.value.code == 130
    assert credentials.value == before
    output = capsys.readouterr()
    assert output.out == ""
    assert "Traceback" not in output.err


@pytest.mark.parametrize("stored", [None, '{"client_secret":"synthetic-secret"}'])
def test_missing_or_invalid_saved_configuration_fails_safely(
    credentials: MemoryCredentials, stored: str | None
) -> None:
    credentials.value = stored
    with pytest.raises(ConfigurationError) as result:
        load_settings()
    assert "configure" in str(result.value)
    assert "synthetic-secret" not in str(result.value)


def test_credential_store_failures_are_sanitized(
    credentials: MemoryCredentials, monkeypatch: pytest.MonkeyPatch
) -> None:
    operation = read_configuration
    from action1_mcp.local_credentials import CredentialStoreError

    def denied() -> None:
        raise RuntimeError("synthetic-secret backend detail")

    monkeypatch.setattr("action1_mcp.local_credentials._native_backend", denied)
    with pytest.raises(CredentialStoreError) as result:
        operation()
    assert "synthetic-secret" not in str(result.value)
    assert "environment" in str(result.value)


def test_forget_removes_only_the_saved_profile_and_is_repeatable(
    credentials: MemoryCredentials, capsys: pytest.CaptureFixture[str]
) -> None:
    credentials.value = json.dumps(saved_values())
    main(["forget"])
    main(["forget"])
    assert credentials.value is None
    assert capsys.readouterr().out == ""


def test_help_and_unknown_arguments_never_load_settings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unexpected() -> None:
        pytest.fail("CLI control commands must not load server settings")

    monkeypatch.setattr("action1_mcp.cli.configure", unexpected)
    main(["--help"])
    with pytest.raises(SystemExit) as result:
        main(["--transport", "http"])
    assert result.value.code == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "configure" in output.err


class MemoryWindowsVault:
    def __init__(self) -> None:
        self.records: dict[str, dict[str, object]] = {}
        self.denied = False

    def CredRead(self, TargetName: str, Type: int) -> dict[str, object]:
        if self.denied:
            raise OSError(5, "synthetic-secret")
        if TargetName not in self.records:
            raise OSError(1168, "Not found")
        return self.records[TargetName]

    def CredWrite(self, Credential: dict[str, object], Flags: int) -> None:
        if self.denied:
            raise OSError(5, "synthetic-secret")
        target = Credential["TargetName"]
        assert isinstance(target, str)
        blob = Credential["CredentialBlob"]
        assert isinstance(blob, str)
        self.records[target] = Credential | {"CredentialBlob": blob.encode("utf-16-le")}

    def CredDelete(self, TargetName: str, Type: int) -> None:
        del self.records[TargetName]


def test_windows_credentials_replace_and_delete_one_profile_preserving_other_records() -> None:
    from action1_mcp.windows_credentials import WindowsCredentials

    vault = MemoryWindowsVault()
    store = WindowsCredentials(vault)
    store.set_password("other", "user", "unrelated")
    store.set_password("action1", "profile", "old scope")
    profile = json.dumps({"name": "Caf\u00e9 \u4e2d\u6587 \U0001f512"}, ensure_ascii=False)
    store.set_password("action1", "profile", profile)
    assert store.get_password("action1", "profile") == profile
    assert len(vault.records) == 2
    store.delete_password("action1", "profile")
    assert store.get_password("action1", "profile") is None
    assert store.get_password("other", "user") == "unrelated"


def test_windows_denied_store_access_does_not_look_like_missing_configuration() -> None:
    from action1_mcp.windows_credentials import WindowsCredentials

    vault = MemoryWindowsVault()
    store = WindowsCredentials(vault)
    store.set_password("action1", "profile", "old scope")
    vault.denied = True
    with pytest.raises(OSError):
        store.set_password("action1", "profile", "new scope")
    with pytest.raises(OSError):
        store.get_password("action1", "profile")
    vault.denied = False
    assert store.get_password("action1", "profile") == "old scope"


if sys.platform != "win32":

    def test_terminal_setup_masks_credentials_and_accepts_backspace_without_revealing_values(
        tmp_path: Path,
    ) -> None:
        import os
        import pty
        import select
        import subprocess
        import time

        program = """
import json
from action1_mcp import cli

def check_profile(value):
    profile = json.loads(value)
    assert profile["client_id"] == "synthetic-client"
    assert profile["client_secret"] == "synthetic-secret"
    assert profile["allowed_org_ids"] == ["org-1"]

cli.read_configuration = lambda: None
cli.save_configuration = check_profile
cli.main(["configure"])
"""
        env = os.environ | {"PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
        master, slave = pty.openpty()
        process = subprocess.Popen(
            [sys.executable, "-c", program],
            stdin=slave,
            stderr=slave,
            stdout=subprocess.PIPE,
            cwd=tmp_path,
            env=env,
            start_new_session=True,
        )
        os.close(slave)
        transcript = bytearray()

        def expect(prompt: bytes) -> bytes:
            start = len(transcript)
            deadline = time.monotonic() + 10
            while prompt not in transcript[start:]:
                if time.monotonic() >= deadline or process.poll() is not None:
                    pytest.fail("Credential setup did not reach the next terminal prompt")
                if select.select([master], [], [], 0.1)[0]:
                    chunk = os.read(master, 65536)
                    assert chunk, "Credential setup closed the terminal unexpectedly"
                    transcript.extend(chunk)
            return bytes(transcript[start:])

        try:
            expect(b"Action1 server URL (")
            os.write(master, b"http://example.test\n")
            url_error = expect(b"Action1 server URL (")
            assert b"ACTION1_MCP_URL:" in url_error
            assert b"Client ID:" not in url_error
            os.write(master, b"https://app.eu.action1.com\n")
            expect(b"Client ID: ")
            os.write(master, b"\n")
            assert b"ACTION1_MCP_CLIENT_ID: must not be blank" in expect(b"Client ID: ")
            os.write(master, b"synthetic-clienX\x7ft\n")
            client_output = expect(b"Client secret: ")
            assert b"*" * len("synthetic-clienX") in client_output
            os.write(master, b"synthetic-secret\n")
            secret_output = expect(b"Organization ID(s): ")
            assert b"*" * len("synthetic-secret") in secret_output
            assert b"synthetic-client" not in transcript
            assert b"synthetic-clienX" not in transcript
            assert b"synthetic-secret" not in transcript
            os.write(master, b"org-1\n\n")
            stdout, _ = process.communicate(timeout=10)
            assert process.returncode == 0
            assert stdout == b""
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            os.close(master)


def test_fresh_setup_without_organization_ids_preserves_automatic_scope(
    credentials: MemoryCredentials, monkeypatch: pytest.MonkeyPatch
) -> None:
    terminal_setup(monkeypatch, scope="")
    main(["configure"])
    assert credentials.value is not None
    assert json.loads(credentials.value)["allowed_org_ids"] == []
    assert load_settings().allowed_org_ids == ()
