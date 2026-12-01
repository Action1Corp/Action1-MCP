"""One native Windows credential, without shadow records or fallback lookup."""

from typing import Protocol

CREDENTIAL_TYPE_GENERIC = 1
PERSIST_LOCAL_MACHINE = 2
ERROR_NOT_FOUND = 1168


class WindowsVault(Protocol):
    """The native credential API exposed by keyring's Windows dependency."""

    def CredRead(self, _target: str, _kind: int, /) -> dict[str, object]: ...

    def CredWrite(self, _credential: dict[str, object], _flags: int, /) -> None: ...

    def CredDelete(self, _target: str, _kind: int, /) -> None: ...


class WindowsCredentials:
    """Replace and remove exactly one application credential."""

    def __init__(self, vault: WindowsVault) -> None:
        self._vault = vault

    def get_password(self, service: str, username: str) -> str | None:
        try:
            credential = self._vault.CredRead(f"{service}/{username}", CREDENTIAL_TYPE_GENERIC)
        except Exception as error:
            if error.args and error.args[0] == ERROR_NOT_FOUND:
                return None
            raise
        value = credential["CredentialBlob"]
        if not isinstance(value, bytes):
            raise ValueError("Invalid stored configuration")
        return value.decode("utf-16-le")

    def set_password(self, service: str, username: str, password: str) -> None:
        self._vault.CredWrite(
            {
                "Type": CREDENTIAL_TYPE_GENERIC,
                "TargetName": f"{service}/{username}",
                "UserName": username,
                "CredentialBlob": password,
                "Persist": PERSIST_LOCAL_MACHINE,
            },
            0,
        )

    def delete_password(self, service: str, username: str) -> None:
        self._vault.CredDelete(f"{service}/{username}", CREDENTIAL_TYPE_GENERIC)
