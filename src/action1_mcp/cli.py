"""Local credential setup and the stdio server command."""

import argparse
import json
import sys
import warnings
from collections.abc import Callable, Sequence
from getpass import GetPassWarning
from typing import NoReturn

from pydantic import TypeAdapter, ValidationError

from action1_mcp.config import (
    ClientId,
    ClientSecret,
    ConfigurationError,
    OrganizationIds,
    PublicSettingName,
    PublicSettings,
    ServerUrl,
    configuration_error_message,
)
from action1_mcp.local_credentials import (
    CredentialStoreError,
    forget_configuration,
    read_configuration,
    save_configuration,
)

if sys.platform == "win32":
    from action1_mcp.windows_terminal import masked_input as getpass
else:
    from getpass import getpass

USAGE = "Usage: action1-mcp [configure [options] | forget | --help]"


class ConfigureArguments(argparse.Namespace):
    url: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    client_secret_stdin: bool = False
    org_id: list[str] | None = None
    help: bool = False


class ConfigureParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise ConfigurationError("Invalid configure options; run action1-mcp configure --help")


def _configuration_from_options(arguments: Sequence[str]) -> PublicSettings | None:
    parser = ConfigureParser(
        prog="action1-mcp configure",
        description=(
            "Replace saved settings without prompts. Omitted organization IDs discover all "
            "accessible organizations at each startup."
        ),
        add_help=False,
    )
    parser.add_argument("--url", help="HTTPS Action1 server origin")
    parser.add_argument("--client-id", help="Action1 API client ID")
    secrets = parser.add_mutually_exclusive_group()
    secrets.add_argument("--client-secret", help="Client secret (visible in process arguments)")
    secrets.add_argument(
        "--client-secret-stdin", action="store_true", help="Read one secret line from stdin"
    )
    parser.add_argument(
        "--org-id", action="append", help="Allowed organization ID; repeat for each organization"
    )
    parser.add_argument("--help", action="store_true", help="Show configure options")
    options = parser.parse_args(arguments, namespace=ConfigureArguments())
    if options.help:
        parser.print_help(file=sys.stderr)
        return None
    values: dict[str, object] = {"allowed_org_ids": options.org_id or []}
    for name, value in (
        ("url", options.url),
        ("client_id", options.client_id),
        ("client_secret", options.client_secret),
    ):
        if value is not None:
            values[name] = value
    if options.client_secret_stdin:
        values["client_secret"] = sys.stdin.readline().rstrip("\r\n")
    return PublicSettings.model_validate(values)


def _prompt(label: str) -> str:
    print(label, end="", file=sys.stderr, flush=True)
    value = sys.stdin.readline()
    if not value:
        raise EOFError
    return value.strip()


def _prompt_setting[T](
    setting: PublicSettingName,
    adapter: TypeAdapter[T],
    read: Callable[[], object],
    current: T | None = None,
) -> T:
    while True:
        try:
            value = read()
            if value == "" and current is not None:
                return current
            return adapter.validate_python(value)
        except ValidationError as error:
            print(configuration_error_message(error, setting), file=sys.stderr)


def _credential_default(value: str | None, *, client_id: bool = False) -> str:
    if value is None:
        return ""
    if not client_id:
        return " [saved; Enter to keep]"
    prefix = "api-key-" if client_id and value.startswith("api-key-") else ""
    domain = "@action1.com" if client_id and value.endswith("@action1.com") else ""
    identifier = value.removeprefix(prefix).removesuffix(domain)
    suffix = identifier[-4:] if len(identifier) > 8 else ""
    return f" [{prefix}********{suffix}{domain}; Enter to keep]"


def _prompt_organizations(current: tuple[str, ...]) -> tuple[str, ...]:
    print(
        "Enter organization IDs one at a time, or paste a comma-separated list.\n"
        "Find each ID after ?org= in its Action1 console URL. Press Enter when finished.\n"
        "Leave the list empty to discover all accessible organizations at each startup.",
        file=sys.stderr,
    )
    if current:
        print(
            f"Current organization IDs: {', '.join(current)}\n"
            "Press Enter to keep them, enter replacements, or enter - for automatic discovery.",
            file=sys.stderr,
        )
    organizations: tuple[str, ...] = ()
    adapter = TypeAdapter[OrganizationIds](OrganizationIds)
    while value := _prompt("Organization ID(s): "):
        if value == "-":
            return ()
        try:
            organizations = adapter.validate_python((*organizations, *value.split(",")))
        except ValidationError as error:
            print(configuration_error_message(error, "allowed_org_ids"), file=sys.stderr)
    return organizations or current


def _prompt_configuration() -> PublicSettings:
    """Collect validated settings with masked previews of saved credentials."""
    if not sys.stdin.isatty():
        raise ConfigurationError(
            "Run action1-mcp configure in an interactive terminal or supply configure options; "
            "see action1-mcp configure --help"
        )
    stored = read_configuration()
    current: PublicSettings | None = None
    if stored is not None:
        try:
            current = PublicSettings.model_validate_json(stored)
        except ValidationError as error:
            print(
                f"Saved settings are invalid: {configuration_error_message(error)}\n"
                "Enter a complete replacement.",
                file=sys.stderr,
            )
    print(
        "Configure Action1 MCP for this OS account. Press Enter to keep saved values.",
        file=sys.stderr,
    )
    url_prompt = (
        f"Action1 server URL [{current.url}]: "
        if current is not None
        else "Action1 server URL (e.g. https://app.eu.action1.com): "
    )
    url = _prompt_setting(
        "url",
        TypeAdapter[ServerUrl](ServerUrl),
        lambda: _prompt(url_prompt),
        current.url if current is not None else None,
    )
    client_id_default = _credential_default(
        current.client_id if current is not None else None, client_id=True
    )
    client_secret_default = _credential_default(
        current.client_secret.get_secret_value() if current is not None else None
    )
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        try:
            client_id = _prompt_setting(
                "client_id",
                TypeAdapter[ClientId](ClientId),
                lambda: getpass(
                    f"Client ID{client_id_default}: ", stream=sys.stderr, echo_char="*"
                ),
                current.client_id if current is not None else None,
            )
            client_secret = _prompt_setting(
                "client_secret",
                TypeAdapter[ClientSecret](ClientSecret),
                lambda: getpass(
                    f"Client secret{client_secret_default}: ", stream=sys.stderr, echo_char="*"
                ),
                current.client_secret if current is not None else None,
            )
        except GetPassWarning, OSError:
            raise ConfigurationError(
                "Secure terminal input is unavailable; use a local terminal"
            ) from None
    organizations = _prompt_organizations(current.allowed_org_ids if current is not None else ())
    return PublicSettings(
        url=url,
        client_id=client_id,
        client_secret=client_secret,
        allowed_org_ids=organizations,
    )


def configure(arguments: Sequence[str] = ()) -> None:
    """Save one complete validated profile from prompts or explicit options."""
    try:
        public = _configuration_from_options(arguments) if arguments else _prompt_configuration()
    except ValidationError as error:
        raise ConfigurationError(configuration_error_message(error)) from None
    if public is None:
        return
    record = public.model_dump(mode="json", exclude={"client_secret"})
    record["client_secret"] = public.client_secret.get_secret_value()
    save_configuration(json.dumps(record, separators=(",", ":")))
    print("Action1 MCP settings saved. Restart your MCP client to use them.", file=sys.stderr)


def main(arguments: Sequence[str] | None = None) -> None:
    """Handle explicit setup commands before composing the MCP server."""
    args = list(sys.argv[1:] if arguments is None else arguments)
    try:
        match args:
            case []:
                from action1_mcp.server import main as serve

                serve()
            case ["configure", *options]:
                configure(options)
            case ["forget"]:
                forget_configuration()
                print("Saved Action1 MCP settings removed.", file=sys.stderr)
            case ["--help"] | ["-h"]:
                print(USAGE, file=sys.stderr)
                print(
                    "No arguments: serve MCP over stdio. Run configure --help for setup options.",
                    file=sys.stderr,
                )
            case _:
                raise ConfigurationError(USAGE)
    except (ConfigurationError, CredentialStoreError) as error:
        print(f"Action1 MCP configuration error: {error}", file=sys.stderr)
        raise SystemExit(2) from None
    except EOFError, KeyboardInterrupt:
        print("Action1 MCP cancelled.", file=sys.stderr)
        raise SystemExit(130) from None
