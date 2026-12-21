"""Bounded evidence pages and explicit continuation positions."""

from collections.abc import Callable, Iterable, Sequence
from typing import Literal, NamedTuple, Protocol, Self, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from action1_mcp.action1_api.contracts import PagePrefix
from action1_mcp.exceptions import Action1MCPError, InvalidUpstreamResponse
from action1_mcp.limits import MAX_EVIDENCE_MEMBERS, page_budget, page_item_size


class Page[T](BaseModel):
    """One bounded page of typed Action1 records."""

    items: list[T]
    next_offset: int | None = Field(default=None, ge=0)
    total_items: int | None = None


class UpstreamPage(Protocol):
    """Common fields on full and abridged Action1 responses."""

    @property
    def items(self) -> Sequence[object]: ...

    @property
    def total_items(self) -> str | None: ...


@runtime_checkable
class LinkedPage(Protocol):
    @property
    def next_page(self) -> str | None: ...

    @property
    def model_fields_set(self) -> set[str]: ...


class PageWindow(NamedTuple):
    total: int | None
    has_next: bool


def page_window(
    source: UpstreamPage | PagePrefix[UpstreamPage],
    offset: int,
    limit: int,
    *,
    allow_lower_bound: bool = False,
) -> PageWindow:
    """Reconcile the original row count, validated prefix, population and optional link."""
    if isinstance(source, PagePrefix):
        count = source.source_count
        source = source.page
    else:
        count = len(source.items)
    total = parse_page_total(
        source.total_items,
        current_offset=offset,
        returned_item_count=count,
        allow_lower_bound=allow_lower_bound,
    )
    if isinstance(source, LinkedPage):
        if source.next_page is None and "next_page" in source.model_fields_set:
            raise InvalidUpstreamResponse("Action1 returned a null continuation marker")
        linked = bool(source.next_page)
    elif total is None:
        raise InvalidUpstreamResponse("Action1 abridged page is missing its required total")
    else:
        linked = False
    if total is None:
        return PageWindow(
            None, linked or source.total_items is not None or count > len(source.items)
        )
    if linked and count <= limit and offset + count == total:
        raise InvalidUpstreamResponse("Action1 continuation exceeds its total")
    return PageWindow(total, offset + len(source.items) < total)


class PageBuffer[T]:
    """Accumulate whole JSON array elements, including separators and any repeated scope."""

    def __init__(self, max_bytes: int, limit: int = MAX_EVIDENCE_MEMBERS) -> None:
        self.items: list[T] = []
        self._limit = min(limit, MAX_EVIDENCE_MEMBERS)
        self._remaining = max_bytes - page_item_size(())

    @property
    def available(self) -> int:
        if len(self.items) >= self._limit:
            return 0
        return self._remaining - bool(self.items)

    def append(self, item: T, *, scope_id: str | None = None) -> bool:
        size = page_item_size(item)
        if scope_id is not None:
            size += page_item_size(scope_id) + 1
        if size > self.available:
            return False
        self._remaining = self.available - size
        self.items.append(item)
        return True


def bounded_page[T](
    items: Iterable[T | None],
    *,
    offset: int,
    has_next: bool,
    limit: int = MAX_EVIDENCE_MEMBERS,
    total_items: int | None = None,
    max_bytes: int | None = None,
    scope_id: Callable[[T], str] | None = None,
) -> Page[T]:
    """Bound complete rows while preserving consumed source positions through local filters."""
    rows = PageBuffer[T](page_budget() if max_bytes is None else max_bytes, limit)
    consumed = 0
    for item in items:
        if item is not None and not rows.append(
            item, scope_id=scope_id(item) if scope_id else None
        ):
            if not rows.items:
                raise InvalidUpstreamResponse("Action1 record exceeds its byte budget")
            has_next = True
            break
        consumed += 1
    if has_next and consumed == 0:
        raise InvalidUpstreamResponse("Action1 returned an invalid paginated response")
    return Page(
        items=rows.items,
        next_offset=offset + consumed if has_next else None,
        total_items=total_items,
    )


def bounded_prefix[T](
    items: Iterable[T], *, max_bytes: int | None = None, scope_id: Callable[[T], str] | None = None
) -> tuple[list[T], bool]:
    """Bound a snapshot using the same complete-row policy as paginated evidence."""
    page = bounded_page(items, offset=0, has_next=False, max_bytes=max_bytes, scope_id=scope_id)
    return page.items, page.next_offset is not None


def project_page[T](
    source: UpstreamPage | PagePrefix[UpstreamPage],
    items: Iterable[T | None],
    *,
    offset: int,
    limit: int,
    max_bytes: int | None = None,
    filtered: bool = False,
    allow_lower_bound: bool = False,
    scope_id: Callable[[T], str] | None = None,
) -> Page[T]:
    """Validate the population before discarding filtered or over-budget rows."""
    total, has_next = page_window(source, offset, limit, allow_lower_bound=allow_lower_bound)
    return bounded_page(
        items,
        offset=offset,
        limit=limit,
        max_bytes=max_bytes,
        scope_id=scope_id,
        total_items=None if filtered else total,
        has_next=has_next,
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
    try:
        total = int(value)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned an invalid page total") from None
    if current_offset + returned_item_count > total:
        raise InvalidUpstreamResponse("Action1 returned an inconsistent page total")
    return total


class Snapshot[T](BaseModel):
    """One evidence object with its next raw source position."""

    data: T
    total_items: int | None = Field(default=None, ge=0)
    next_offset: int | None = Field(default=None, ge=0)


def project_snapshot[T, U](
    source: UpstreamPage,
    items: Iterable[T | None],
    assemble: Callable[[Page[T]], U],
    *,
    org_id: str,
    offset: int,
    limit: int,
    filtered: bool = False,
    allow_lower_bound: bool = False,
) -> Snapshot[U]:
    """Size the fixed result with an empty page, then assemble it with the rows that fit."""
    page = project_page(
        source,
        items,
        offset=offset,
        limit=limit,
        filtered=filtered,
        allow_lower_bound=allow_lower_bound,
        max_bytes=page_budget(org_id, assemble(Page[T](items=[]))),
    )
    return Snapshot(data=assemble(page), total_items=page.total_items, next_offset=page.next_offset)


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
