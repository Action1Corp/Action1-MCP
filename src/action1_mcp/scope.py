"""Process-local organization scope resolved independently of saved configuration."""

from typing import Protocol

from action1_mcp.config import ServerUrl, Settings, validate_allowed_org_ids
from action1_mcp.exceptions import ReadinessValidationFailed


class ConnectionScope(Protocol):
    @property
    def url(self) -> ServerUrl: ...

    @property
    def allowed_org_ids(self) -> tuple[str, ...]: ...


class ProcessScope:
    def __init__(self, settings: Settings) -> None:
        self.url = settings.url
        self._allowed_org_ids = settings.allowed_org_ids
        self.automatic = not bool(settings.allowed_org_ids)

    @property
    def allowed_org_ids(self) -> tuple[str, ...]:
        return self._allowed_org_ids

    def resolve(self, organization_ids: tuple[str, ...]) -> None:
        if self._allowed_org_ids:
            return
        if not organization_ids:
            raise ReadinessValidationFailed("No accessible Action1 organizations were found")
        self._allowed_org_ids = validate_allowed_org_ids(organization_ids)
