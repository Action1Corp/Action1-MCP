"""Adapt Action1 report catalog, data, and status reads."""

from collections.abc import Iterable
from typing import Protocol

from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import (
    ApiReportDataDetails,
    ApiReportDataQuery,
    ApiReportDataSimple,
    ApiReportDataSummary,
    ApiReportDrilldownQuery,
    ApiReportErrorsQuery,
    ApiReportsQuery,
)
from action1_mcp.action1_api.generated.models import ApiReportDataResponse as _ReportDataPage
from action1_mcp.action1_api.generated.models import ApiReportError as _ReportErrorRow
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.report_fields import bounded_report_json
from action1_mcp.cache import SnapshotCache
from action1_mcp.config import Settings
from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, DEFAULT_REPORT_ERROR_LIMIT, validate_page_limit
from action1_mcp.mcp_models.reports import (
    ReportDrilldownEvidence,
    ReportErrorCategory,
    ReportErrorEvidence,
    ReportFieldValue,
    ReportFilters,
    ReportRow,
    ReportRunEvidence,
    ReportState,
    ReportStatus,
    ReportSummary,
)
from action1_mcp.pagination import (
    Page,
    Snapshot,
    UpstreamPage,
    bounded_page,
    page_has_next,
    parse_page_total,
)

MAX_CATALOG_ITEMS = 5_000
MAX_REPORT_FIELDS = 50
MAX_FIELD_NAME_LENGTH = 200
MAX_FIELD_VALUE_LENGTH = 2_000


class ReportReader(Protocol):
    """Narrow report reads consumed by MCP report tools."""

    async def list_reports(
        self,
        *,
        query: str | None = None,
        category_id: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[ReportSummary]: ...

    async def run_report(
        self,
        org_id: str,
        report_id: str,
        *,
        filters: ReportFilters,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Snapshot[ReportRunEvidence]: ...

    async def get_report_status(
        self,
        org_id: str,
        report_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_REPORT_ERROR_LIMIT,
    ) -> Snapshot[ReportStatus]: ...

    async def get_report_drilldown(
        self,
        org_id: str,
        report_id: str,
        parent_row_id: str,
        *,
        query: str | None = None,
        live_only: bool | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Snapshot[ReportDrilldownEvidence]: ...


class ReportAdapter:
    """Project report definitions and data from generated Action1 operations."""

    def __init__(self, transport: Action1Transport, settings: Settings) -> None:
        self._transport = transport
        self._catalog_cache = SnapshotCache(self._load_catalog, settings.catalog_cache_ttl_seconds)

    async def list_reports(
        self,
        *,
        query: str | None = None,
        category_id: str | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[ReportSummary]:
        """Filter and locally paginate the cached enterprise report catalog."""
        validate_page_limit(limit)
        normalized_query = _normalize_optional_text(query, "query")
        normalized_category = _normalize_optional_text(category_id, "category_id")
        reports = await self._catalog_cache.get()
        filtered = [
            report
            for report in reports
            if (
                normalized_query is None
                or normalized_query.casefold() in report.name.casefold()
                or normalized_query.casefold() in report.description.casefold()
            )
            and (
                normalized_category is None
                or report.category_id is not None
                and report.category_id.casefold() == normalized_category.casefold()
            )
        ]
        return bounded_page(
            filtered[offset : offset + limit],
            offset=offset,
            limit=limit,
            has_next=offset + limit < len(filtered),
        )

    async def run_report(
        self,
        org_id: str,
        report_id: str,
        *,
        filters: ReportFilters,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Snapshot[ReportRunEvidence]:
        """Read one bounded report page without starting a requery."""
        validate_page_limit(limit)
        page = await self._read_report_data(
            org_id,
            report_id,
            filters=filters,
            offset=offset,
            limit=limit,
        )
        bounded = _project_report_page(
            page,
            (
                _to_report_row(item)
                if filters.live_only is not True or item.response_type == "live"
                else None
                for item in page.items
            ),
            offset=offset,
            limit=limit,
        )
        rows = bounded.items
        return Snapshot[ReportRunEvidence](
            data=ReportRunEvidence(
                report_id=report_id,
                applied_filters=filters,
                rows=rows,
                total_rows=None if filters.live_only is True else bounded.total_items,
                total_errors=_parse_optional_count(page.total_errors),
                total_sent_requests=_parse_optional_count(page.total_sent_requests),
                total_live_responses=_parse_optional_count(page.total_live_responses),
                last_requery=page.last_requery,
                returned_live_rows=sum(row.response_type == "live" for row in rows),
                returned_cached_rows=sum(row.response_type == "cache" for row in rows),
                returned_unknown_rows=sum(row.response_type == "unknown" for row in rows),
            ),
            next_offset=bounded.next_offset,
        )

    async def get_report_status(
        self,
        org_id: str,
        report_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_REPORT_ERROR_LIMIT,
    ) -> Snapshot[ReportStatus]:
        """Read documented counters and independently bounded sanitized errors."""
        validate_page_limit(limit)
        data_page = await self._read_report_data(
            org_id,
            report_id,
            filters=ReportFilters(),
            offset=0,
            limit=1,
        )
        sent = _parse_optional_count(data_page.total_sent_requests)
        live = _parse_optional_count(data_page.total_live_responses)
        errors_total = _parse_optional_count(data_page.total_errors)
        state, unresolved = _derive_report_state(sent=sent, live=live, errors=errors_total)
        errors: list[ReportErrorEvidence] = []
        next_offset = None
        if errors_total is None or errors_total > 0:
            error_page = await operations.report_errors(
                self._transport,
                org_id=org_id,
                report_id=report_id,
                query=ApiReportErrorsQuery.model_validate({"from": offset, "limit": limit}),
            )
            bounded_errors = _project_report_page(
                error_page,
                (_to_report_error(item) for item in error_page.items),
                offset=offset,
                limit=limit,
            )
            if errors_total is not None and bounded_errors.total_items is not None:
                if bounded_errors.total_items != errors_total:
                    state = "unknown"
            errors = bounded_errors.items
            next_offset = bounded_errors.next_offset
        return Snapshot[ReportStatus](
            data=ReportStatus(
                report_id=report_id,
                state=state,
                last_requery=data_page.last_requery,
                total_sent_requests=sent,
                total_live_responses=live,
                total_errors=errors_total,
                unresolved_endpoint_count=unresolved,
                unresolved_state=(
                    "unknown"
                    if unresolved is None
                    else "offline_or_pending"
                    if unresolved > 0
                    else "none"
                ),
                errors=errors,
            ),
            next_offset=next_offset,
        )

    async def get_report_drilldown(
        self,
        org_id: str,
        report_id: str,
        parent_row_id: str,
        *,
        query: str | None = None,
        live_only: bool | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Snapshot[ReportDrilldownEvidence]:
        """Read one bounded report-row drill-down without following a relation URL."""
        validate_page_limit(limit)
        normalized_report_id = _normalize_optional_text(report_id, "report_id")
        normalized_row_id = _normalize_optional_text(parent_row_id, "parent_row_id")
        assert normalized_report_id is not None and normalized_row_id is not None
        text_filter = _normalize_optional_text(query, "query")
        page = await operations.report_drilldown(
            self._transport,
            org_id=org_id,
            report_id=normalized_report_id,
            report_row_id=normalized_row_id,
            query=ApiReportDrilldownQuery.model_validate(
                {
                    "from": offset,
                    "limit": limit,
                    **({"filter": text_filter} if text_filter is not None else {}),
                    **(
                        {"live_only": "yes" if live_only else "no"} if live_only is not None else {}
                    ),
                }
            ),
        )
        bounded = _project_report_page(
            page,
            (
                _to_report_row(item)
                if live_only is not True or item.response_type == "live"
                else None
                for item in page.items
            ),
            offset=offset,
            limit=limit,
        )
        return Snapshot[ReportDrilldownEvidence](
            data=ReportDrilldownEvidence(
                report_id=normalized_report_id,
                parent_row_id=normalized_row_id,
                query=text_filter,
                live_only=live_only,
                rows=bounded.items,
                total_rows=None if live_only is True else bounded.total_items,
            ),
            next_offset=bounded.next_offset,
        )

    async def _load_catalog(self) -> tuple[ReportSummary, ...]:
        catalog = await operations.reports(
            self._transport, query=ApiReportsQuery.model_validate({"subtree": "Yes"})
        )
        if len(catalog.items) > MAX_CATALOG_ITEMS:
            raise InvalidUpstreamResponse("Action1 report catalog exceeds the safety cap")
        return tuple(
            ReportSummary(
                id=item.id,
                name=item.name,
                description=item.description or "",
                category_id=_last_path_segment(item.parent_category),
                builtin=item.builtin,
                simple=item.simple,
            )
            for item in catalog.items
            if item.type == "Report"
        )

    async def _read_report_data(
        self,
        org_id: str,
        report_id: str,
        *,
        filters: ReportFilters,
        offset: int,
        limit: int,
    ) -> _ReportDataPage:
        query: dict[str, str | int | bool | None] = {"from": offset, "limit": limit}
        if filters.query is not None:
            query["filter"] = filters.query
        if filters.endpoint_id is not None:
            query["endpoint_id"] = filters.endpoint_id
        if filters.live_only is not None:
            query["live_only"] = "yes" if filters.live_only else "no"
        if filters.include_details:
            query["details"] = "yes"
        payload = await operations.report_data(
            self._transport,
            org_id=org_id,
            report_id=report_id,
            query=ApiReportDataQuery.model_validate(query),
        )
        return payload


def _to_report_row(
    row: ApiReportDataSimple | ApiReportDataSummary | ApiReportDataDetails,
) -> ReportRow:
    bounded_fields: dict[str, ReportFieldValue] = {}
    fields_partial = len(row.fields) > MAX_REPORT_FIELDS
    for raw_name, raw_value in list(row.fields.items())[:MAX_REPORT_FIELDS]:
        if not raw_name.strip():
            raise InvalidUpstreamResponse("Action1 report row contains a blank field name")
        name = raw_name[:MAX_FIELD_NAME_LENGTH]
        fields_partial = fields_partial or len(raw_name) > len(name)
        if isinstance(raw_value, str):
            value: ReportFieldValue = raw_value[:MAX_FIELD_VALUE_LENGTH]
            fields_partial = fields_partial or len(raw_value) > len(value)
        elif isinstance(raw_value, int | float | bool) or raw_value is None:
            value = raw_value
        else:
            value, nested_partial = bounded_report_json(raw_value, max_chars=MAX_FIELD_VALUE_LENGTH)
            fields_partial = fields_partial or nested_partial
        if name in bounded_fields:
            raise InvalidUpstreamResponse("Action1 report field names collide after bounding")
        bounded_fields[name] = value
    return ReportRow(
        row_id=row.id,
        fields=bounded_fields,
        fields_partial=fields_partial,
        last_refresh=row.last_refresh,
        response_type=row.response_type or "unknown",
    )


def _to_report_error(error: _ReportErrorRow) -> ReportErrorEvidence:
    description = (error.description or "").casefold()
    category: ReportErrorCategory = "unknown"
    if any(term in description for term in ("permission", "access denied", "unauthorized")):
        category = "permission"
    elif any(term in description for term in ("timeout", "timed out")):
        category = "timeout"
    elif any(term in description for term in ("offline", "not connected")):
        category = "offline"
    elif any(term in description for term in ("script", "error code", "failed", "execution")):
        category = "execution"
    return ReportErrorEvidence(
        error_id=error.id,
        timestamp=error.timestamp,
        endpoint_id=error.endpoint_id,
        endpoint_name=error.endpoint_name,
        category=category,
    )


def _derive_report_state(
    *,
    sent: int | None,
    live: int | None,
    errors: int | None,
) -> tuple[ReportState, int | None]:
    if sent is None or live is None or errors is None:
        return "unknown", None
    accounted = live + errors
    if accounted > sent:
        return "unknown", None
    unresolved = sent - accounted
    if unresolved > 0:
        return "pending", unresolved
    if sent > 0 and live == 0 and errors == sent:
        return "failed", 0
    if errors > 0:
        return "partial", 0
    return "complete", 0


def _project_report_page[T, U](
    source: UpstreamPage[T], items: Iterable[U | None], *, offset: int, limit: int
) -> Page[U]:
    """Bound report evidence using raw positions and exact or lower-bound populations."""
    total = parse_page_total(
        source.total_items,
        current_offset=offset,
        returned_item_count=len(source.items),
        allow_lower_bound=True,
    )
    return bounded_page(
        items,
        offset=offset,
        limit=limit,
        total_items=total,
        has_next=(
            page_has_next(source)
            or (source.total_items is not None and source.total_items.endswith("+"))
            or (total is not None and offset + len(source.items) < total)
        ),
    )


def _parse_optional_count(value: str | None) -> int | None:
    if value is None:
        return None
    if not value.isascii() or not value.isdecimal():
        raise InvalidUpstreamResponse("Action1 returned an invalid report counter")
    try:
        return int(value)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned an invalid report counter") from None


def _last_path_segment(value: str | None) -> str | None:
    if value is None:
        return None
    segment = value.rstrip("/").rsplit("/", maxsplit=1)[-1]
    return segment or None


def _normalize_optional_text(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{name} must not be blank")
    return normalized
