"""Validated, process-level configuration for the Action1 MCP server."""

import json
import os
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)
from pydantic_core import PydanticCustomError
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from action1_mcp.local_credentials import CredentialStoreError, read_configuration

ENV_PREFIX = "ACTION1_MCP_"
MAX_CACHE_TTL_SECONDS = 300


def validate_url(url: HttpUrl) -> HttpUrl:
    """Require a credential-free HTTPS origin for every Action1 request."""
    if (
        url.scheme != "https"
        or url.username is not None
        or url.password is not None
        or url.path not in (None, "/")
        or url.query is not None
        or url.fragment is not None
    ):
        raise ValueError("url must be an HTTPS origin")
    return url


def validate_client_id(client_id: str) -> str:
    """Reject missing credentials during startup rather than on first use."""
    if not client_id.strip():
        raise ValueError("client_id must not be empty")
    return client_id


def validate_client_secret(client_secret: SecretStr) -> SecretStr:
    """Reject a missing secret during startup rather than on first use."""
    if not client_secret.get_secret_value().strip():
        raise ValueError("client_secret must not be empty")
    return client_secret


def validate_allowed_org_ids(org_ids: tuple[str, ...]) -> tuple[str, ...]:
    """Require explicit organization IDs and reject Action1's tenant-wide scope."""
    normalized_org_ids = tuple(org_id.strip() for org_id in org_ids)
    if any(not org_id for org_id in normalized_org_ids):
        raise PydanticCustomError("blank_org_id", "organization IDs must not be blank")
    if any(org_id.casefold() == "all" for org_id in normalized_org_ids):
        raise PydanticCustomError("all_org_id", "organization IDs must not contain all")
    if len(set(normalized_org_ids)) != len(normalized_org_ids):
        raise PydanticCustomError("duplicate_org_id", "organization IDs must be unique")
    return normalized_org_ids


ServerUrl = Annotated[HttpUrl, AfterValidator(validate_url)]
ClientId = Annotated[str, AfterValidator(validate_client_id)]
ClientSecret = Annotated[SecretStr, AfterValidator(validate_client_secret)]
OrganizationIds = Annotated[tuple[str, ...], AfterValidator(validate_allowed_org_ids)]
type PublicSettingName = Literal["url", "client_id", "client_secret", "allowed_org_ids"]


class PublicSettings(BaseModel):
    """One complete operator configuration, independent of its source."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    url: ServerUrl
    client_id: ClientId = Field(repr=False)
    client_secret: ClientSecret
    allowed_org_ids: OrganizationIds = ()


class PublicEnvironmentSettings(PublicSettings, BaseSettings):
    """Operator-provided settings loaded exclusively from the environment."""

    model_config = SettingsConfigDict(env_prefix=ENV_PREFIX, extra="ignore", frozen=True)

    allowed_org_ids: Annotated[OrganizationIds, NoDecode] = ()

    @field_validator("allowed_org_ids", mode="before")
    @classmethod
    def parse_organization_input(_cls, value: object) -> object:
        """Accept comma-separated IDs while retaining JSON-array configurations."""
        if not isinstance(value, str):
            return value
        text = value.strip()
        return json.loads(text) if text.startswith("[") else text.split(",")


class Settings(PublicSettings):
    """Immutable validated server configuration and internal request policy."""

    request_timeout_seconds: float = Field(default=30.0, gt=0)
    connect_timeout_seconds: float = Field(default=5.0, gt=0)
    read_timeout_seconds: float = Field(default=20.0, gt=0)
    write_timeout_seconds: float = Field(default=10.0, gt=0)
    pool_timeout_seconds: float = Field(default=5.0, gt=0)
    get_max_attempts: int = Field(default=3, ge=1, le=3)
    retry_base_delay_seconds: float = Field(default=0.25, gt=0)
    retry_max_delay_seconds: float = Field(default=2.0, gt=0)
    retry_jitter_seconds: float = Field(default=0.1, ge=0)
    organization_cache_ttl_seconds: float = Field(default=30.0, gt=0, le=MAX_CACHE_TTL_SECONDS)
    catalog_cache_ttl_seconds: float = Field(default=60.0, gt=0, le=MAX_CACHE_TTL_SECONDS)

    @model_validator(mode="after")
    def validate_request_policy(self) -> Settings:
        """Keep retry delays and component timeouts inside the total deadline."""
        if (
            max(
                self.connect_timeout_seconds,
                self.read_timeout_seconds,
                self.write_timeout_seconds,
                self.pool_timeout_seconds,
            )
            > self.request_timeout_seconds
        ):
            raise PydanticCustomError(
                "component_timeout_exceeds_deadline",
                "HTTP component timeouts must not exceed request_timeout_seconds",
            )
        if self.retry_base_delay_seconds > self.retry_max_delay_seconds:
            raise PydanticCustomError(
                "retry_delay_order",
                "retry_base_delay_seconds must not exceed retry_max_delay_seconds",
            )
        return self


class ConfigurationError(Exception):
    """Safe operator-facing startup failure."""


def configuration_error_message(
    error: ValidationError, setting: PublicSettingName | None = None
) -> str:
    issues = error.errors(include_input=False, include_context=False, include_url=False)
    messages: list[str] = []
    for issue in issues:
        location = (setting,) if setting is not None else issue["loc"]
        if not location or location[0] not in PublicEnvironmentSettings.model_fields:
            continue
        field = location[0]
        match field, issue["type"]:
            case _, "missing":
                reason = "is required"
            case "url", _:
                reason = "enter an HTTPS server URL without credentials, a path, query, or fragment"
            case "client_id" | "client_secret", "value_error":
                reason = "must not be blank"
            case "client_id" | "client_secret", _:
                reason = "must be a nonblank string"
            case "allowed_org_ids", "blank_org_id":
                reason = "remove blank organization IDs"
            case "allowed_org_ids", "all_org_id":
                reason = "replace the reserved all scope with explicit organization IDs"
            case "allowed_org_ids", "duplicate_org_id":
                reason = "remove duplicate organization IDs"
            case "allowed_org_ids", _:
                reason = "enter explicit organization IDs separated by commas or as a JSON array"
            case _:
                continue
        messages.append(f"ACTION1_MCP_{field.upper()}: {reason}")
    return "\n".join(messages) if messages else "internal server configuration is invalid"


def load_settings() -> Settings:
    """Load one complete environment or saved configuration without mixing sources."""
    environment_names = {name.upper() for name in os.environ}
    from_environment = any(
        f"{ENV_PREFIX}{name.upper()}" in environment_names for name in PublicSettings.model_fields
    )
    try:
        if from_environment:
            public = PublicEnvironmentSettings()  # pyright: ignore[reportCallIssue]
        else:
            try:
                stored = read_configuration()
            except CredentialStoreError as error:
                raise ConfigurationError(str(error)) from None
            if stored is None:
                raise ConfigurationError(
                    "No saved configuration; run action1-mcp configure in a terminal "
                    "or supply the ACTION1_MCP_* environment settings"
                )
            public = PublicSettings.model_validate_json(stored)
        return Settings.model_validate(public.model_dump())
    except ValidationError as error:
        guidance = (
            "" if from_environment else "; run action1-mcp configure to replace saved settings"
        )
        raise ConfigurationError(configuration_error_message(error) + guidance) from None
