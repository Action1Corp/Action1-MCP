"""Closed public selections for tools with route-dependent arguments."""

from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from action1_mcp.limits import (
    SOFTWARE_PAGE_DEFAULT,
)
from action1_mcp.mcp_models.inputs import NonBlank
from action1_mcp.mcp_models.parameters import PageCursor, SoftwareLimit
from action1_mcp.mcp_models.updates import OnlyLatestFilter, validate_sla_day_range


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EndpointId(Selection):
    kind: Literal["id"] = Field(description="Resolve by exact endpoint ID.")
    endpoint_id: NonBlank = Field(description="Exact endpoint ID in the allowed organization.")


class EndpointName(Selection):
    kind: Literal["name"] = Field(description="Resolve by unambiguous exact name.")
    endpoint_name: NonBlank = Field(description="Exact endpoint name; ambiguous matches fail.")


EndpointSelection = Annotated[EndpointId | EndpointName, Field(discriminator="kind")]


class SoftwarePage(Selection):
    cursor: PageCursor = None
    limit: SoftwareLimit = SOFTWARE_PAGE_DEFAULT


class OrganizationUpdates(Selection):
    scope: Literal["organization"] = Field(description="Read organization-wide missing updates.")
    sla_start_day: Annotated[
        int | None, Field(ge=1, strict=True, description="Minimum days until SLA deadline.")
    ] = None
    sla_end_day: Annotated[
        int | None,
        Field(
            ge=1, strict=True, description="Maximum days until SLA deadline, at least the minimum."
        ),
    ] = None
    only_latest: OnlyLatestFilter | None = Field(
        default=None, description="Select latest versions only or include superseded versions."
    )

    @model_validator(mode="after")
    def ordered_sla(self) -> Self:
        validate_sla_day_range(self.sla_start_day, self.sla_end_day)
        return self


class EndpointUpdates(Selection):
    scope: Literal["endpoint"] = Field(description="Read missing updates for one exact endpoint.")
    endpoint_id: NonBlank = Field(description="Exact endpoint ID in the allowed organization.")


UpdateSelection = Annotated[OrganizationUpdates | EndpointUpdates, Field(discriminator="scope")]
