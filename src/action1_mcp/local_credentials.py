"""One application-owned configuration record in the OS credential store."""

import sys
from collections.abc import Callable
from typing import Protocol, cast

from keyring.backend import KeyringBackend

SERVICE = "com.action1.mcp"
ACCOUNT = "configuration-v1"


class CredentialStoreError(Exception):
    """Sanitized local credential-store failure."""


class CredentialBackend(Protocol):
    """Typed boundary around the platform backend's decorated methods."""

    def get_password(self, service: str, username: str) -> str | None: ...

    def set_password(self, service: str, username: str, password: str) -> None: ...

    def delete_password(self, service: str, username: str) -> None: ...


def _native_backend() -> CredentialBackend:
    backend: KeyringBackend
    match sys.platform:
        case "darwin":
            from keyring.backends.macOS import Keyring

            backend = Keyring()
        case "win32":
            from keyring.backends import Windows

            from action1_mcp.windows_credentials import WindowsCredentials, WindowsVault

            return WindowsCredentials(cast(WindowsVault, vars(Windows)["win32cred"]))
        case "linux":
            from keyring.backends.SecretService import Keyring

            backend = Keyring()
        case _:
            raise RuntimeError("Unsupported credential-store platform")
    return cast(CredentialBackend, backend)


def _access[T](operation: Callable[[CredentialBackend], T]) -> T:
    try:
        return operation(_native_backend())
    except Exception:
        raise CredentialStoreError(
            "OS credential store unavailable or access denied; unlock macOS Keychain, "
            "Windows Credential Locker, or Linux Secret Service and retry. "
            "Alternatively supply all ACTION1_MCP_* environment settings"
        ) from None


def read_configuration() -> str | None:
    """Read the complete saved profile without selecting third-party backends."""
    return _access(lambda backend: backend.get_password(SERVICE, ACCOUNT))


def save_configuration(value: str) -> None:
    """Replace one saved record after the caller validates all settings."""
    _access(lambda backend: backend.set_password(SERVICE, ACCOUNT, value))


def forget_configuration() -> None:
    """Remove only this application's record, including a malformed saved profile."""

    def remove(backend: CredentialBackend) -> None:
        if backend.get_password(SERVICE, ACCOUNT) is not None:
            backend.delete_password(SERVICE, ACCOUNT)

    _access(remove)
