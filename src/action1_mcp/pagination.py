"""Bounded evidence pages and explicit continuation positions."""

from collections.abc import Iterable, Sequence
from typing import Literal, Protocol, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from action1_mcp.exceptions import Action1MCPError, InvalidUpstreamResponse
from action1_mcp.limits import MAX_EVIDENCE_MEMBERS, MAX_PAGE_BYTES, json_size


class Page[T](BaseModel):
    """One bounded page of typed Action1 records."""

    items: list[T]
    next_offset: int | None = Field(default=None, ge=0)
    total_items: int | None = None


class UpstreamPage[T](Protocol):
    """Pagination metadata shared by generated Action1 page models."""

    @property
    def items(self) -> Sequence[T]: ...

    @property
    def total_items(self) -> str | None: ...

    @property
    def next_page(self) -> str | None: ...

    @property
    def model_fields_set(self) -> set[str]: ...


def page_has_next[T](source: UpstreamPage[T]) -> bool:
    """Interpret omission and empty links without accepting an explicit null marker."""
    if source.next_page is None and "next_page" in source.model_fields_set:
        raise InvalidUpstreamResponse("Action1 returned a null continuation marker")
    return bool(source.next_page)


def bounded_page[T](
    items: Iterable[T | None],
    *,
    offset: int,
    has_next: bool,
    limit: int = MAX_EVIDENCE_MEMBERS,
    total_items: int | None = None,
    max_bytes: int = MAX_PAGE_BYTES,
) -> Page[T]:
    """Bound complete rows while preserving consumed source positions through local filters."""
    retained: list[T] = []
    size = 2
    consumed = 0
    for item in items:
        if item is not None:
            next_size = size + json_size(item) + bool(retained)
            if next_size > max_bytes or len(retained) >= min(limit, MAX_EVIDENCE_MEMBERS):
                if not retained:
                    raise InvalidUpstreamResponse("Action1 record exceeds its byte budget")
                return Page(
                    items=retained,
                    next_offset=offset + consumed,
                    total_items=total_items,
                )
            retained.append(item)
            size = next_size
        consumed += 1
    if has_next and consumed == 0:
        raise InvalidUpstreamResponse("Action1 returned an invalid paginated response")
    return Page(
        items=retained,
        next_offset=offset + consumed if has_next else None,
        total_items=total_items,
    )


def project_page[T, U](
    source: UpstreamPage[T],
    items: Iterable[U | None],
    *,
    offset: int,
    limit: int,
    filtered: bool = False,
    allow_lower_bound: bool = False,
) -> Page[U]:
    """Project validated rows while preserving raw-row continuation and population semantics."""
    total = parse_page_total(
        source.total_items,
        current_offset=offset,
        returned_item_count=len(source.items),
        allow_lower_bound=allow_lower_bound,
    )
    return bounded_page(
        items,
        offset=offset,
        limit=limit,
        total_items=None if filtered else total,
        has_next=page_has_next(source),
    )


def parse_page_total(
    value: str | None,
    *,
    current_offset: int,
    returned_item_count: int,
    allow_lower_bound: bool = False,
) -> int | None:
    """Interpret a generated, validated count without claiming a lower bound is exact."""
    if value is None:
        return None
    if value.endswith("+"):
        if allow_lower_bound:
            return None
        raise InvalidUpstreamResponse("Action1 returned an inexact page total")
    total = int(value)
    if current_offset + returned_item_count > total:
        raise InvalidUpstreamResponse("Action1 returned an inconsistent page total")
    return total


class Snapshot[T](BaseModel):
    """One evidence object with its next raw source position."""

    data: T
    next_offset: int | None = Field(default=None, ge=0)


class StaleContinuation(Action1MCPError):
    """The source evidence backing a continuation changed."""


class UpdateContinuation(BaseModel):
    """Resume a source update row and its CVE list."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    kind: Literal["updates"] = "updates"
    offset: int = Field(default=0, ge=0)
    cve_offset: int = Field(default=0, ge=0)
    fingerprint: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def guarded_fragment(self) -> Self:
        if (self.cve_offset > 0) != (self.fingerprint is not None):
            raise ValueError("a CVE continuation requires its source fingerprint")
        return self


class ImpactContinuation(BaseModel):
    """Independently resume affected endpoints and repository-version CVEs."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    kind: Literal["impact"] = "impact"
    endpoint_offset: int = Field(default=0, ge=0)
    endpoints_done: bool = False
    endpoint_total: int | None = Field(default=None, ge=0)
    cve_offset: int | None = Field(default=0, ge=0)
    fingerprint: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")
