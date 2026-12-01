"""Adapt Action1 vulnerability and affected-endpoint reads."""

import re
from math import isfinite
from typing import Protocol

from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import ApiRemediation as _RemediationRow
from action1_mcp.action1_api.generated.models import (
    ApiRemediationsQuery,
    ApiVulnerabilitiesQuery,
    ApiVulnerabilityEndpointsQuery,
)
from action1_mcp.action1_api.generated.models import ApiVulnerability as _VulnerabilityRow
from action1_mcp.action1_api.generated.models import ApiVulnerableEndpoint as _VulnerableEndpointRow
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.exceptions import Action1ObjectNotFound, InvalidUpstreamResponse
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, validate_page_limit
from action1_mcp.mcp_models.vulnerabilities import (
    AffectedProduct,
    AvailableRemediation,
    RemediationStatus,
    RemediationStatusFilter,
    VulnerabilityDetail,
    VulnerabilityRemediation,
    VulnerabilitySeverityFilter,
    VulnerabilitySummary,
    VulnerableEndpoint,
)
from action1_mcp.pagination import Page, bounded_page, parse_page_total

MAX_CVE_FILTERS = 20
MAX_CVE_SUMMARY_CANDIDATES = 2
MAX_NESTED_EVIDENCE = 25
MAX_DESCRIPTION_LENGTH = 4_000
MAX_REMEDIATION_COMMENT_LENGTH = 1_000
MAX_ACTOR_NAME_LENGTH = 200
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


class VulnerabilityReader(Protocol):
    """Narrow vulnerability reads consumed by MCP tools."""

    async def list_vulnerabilities(
        self,
        org_id: str,
        *,
        endpoint_id: str | None = None,
        cve_ids: tuple[str, ...] = (),
        severity: VulnerabilitySeverityFilter | None = None,
        remediable: bool | None = None,
        remediation_status: RemediationStatusFilter | None = None,
        remediation_days_min: int | None = None,
        remediation_days_max: int | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[VulnerabilitySummary]: ...

    async def list_remediations(
        self,
        org_id: str,
        cve_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[VulnerabilityRemediation]: ...

    async def get_vulnerability_summary(
        self,
        org_id: str,
        cve_id: str,
    ) -> VulnerabilitySummary: ...

    async def get_vulnerability_detail(
        self,
        org_id: str,
        cve_id: str,
    ) -> VulnerabilityDetail: ...

    async def list_affected_endpoints(
        self,
        org_id: str,
        cve_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[VulnerableEndpoint]: ...


class VulnerabilityAdapter:
    """Project vulnerability evidence from generated Action1 operations."""

    def __init__(self, transport: Action1Transport) -> None:
        self._transport = transport

    async def list_vulnerabilities(
        self,
        org_id: str,
        *,
        endpoint_id: str | None = None,
        cve_ids: tuple[str, ...] = (),
        severity: VulnerabilitySeverityFilter | None = None,
        remediable: bool | None = None,
        remediation_status: RemediationStatusFilter | None = None,
        remediation_days_min: int | None = None,
        remediation_days_max: int | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[VulnerabilitySummary]:
        """Read one bounded vulnerability page with documented upstream filters."""
        validate_page_limit(limit)
        normalized_endpoint_id = _normalize_endpoint_filter(endpoint_id)
        normalized_cves = normalize_cve_filters(cve_ids)
        validate_remediation_day_range(remediation_days_min, remediation_days_max)
        optional_query = {
            "endpoint_id": normalized_endpoint_id,
            "CVEIDs": ",".join(normalized_cves) if normalized_cves else None,
            "score": severity,
            "remediation_status": remediation_status,
            "remediation_required_start_day": str(remediation_days_min)
            if remediation_days_min is not None
            else None,
            "remediation_required_end_day": str(remediation_days_max)
            if remediation_days_max is not None
            else None,
        }
        page = await operations.vulnerabilities(
            self._transport,
            org_id=org_id,
            query=ApiVulnerabilitiesQuery.model_validate(
                {
                    "from": offset,
                    "limit": limit,
                    **optional_query,
                }
            ),
        )
        total_items = _required_page_total(
            page.total_items,
            current_offset=offset,
            returned_item_count=len(page.items),
        )
        summaries = (_to_summary(item) for item in page.items)
        return bounded_page(
            (
                item if remediable is None or item.remediable is remediable else None
                for item in summaries
            ),
            offset=offset,
            limit=limit,
            total_items=total_items if remediable is None else None,
            has_next=_has_next_page(offset, len(page.items), total_items),
        )

    async def list_remediations(
        self,
        org_id: str,
        cve_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[VulnerabilityRemediation]:
        """Read one bounded page of compensating controls for an exact CVE."""
        validate_page_limit(limit)
        normalized_cve = _normalize_cve_id(cve_id)
        page = await operations.remediations(
            self._transport,
            org_id=org_id,
            cve_id=normalized_cve,
            query=ApiRemediationsQuery.model_validate({"from": offset, "limit": limit}),
        )
        total = _required_page_total(
            page.total_items,
            current_offset=offset,
            returned_item_count=len(page.items),
        )
        return bounded_page(
            (_to_remediation(item) for item in page.items),
            offset=offset,
            limit=limit,
            total_items=total,
            has_next=_has_next_page(offset, len(page.items), total),
        )

    async def get_vulnerability_summary(
        self,
        org_id: str,
        cve_id: str,
    ) -> VulnerabilitySummary:
        """Resolve one exact CVE summary without selecting a partial match."""
        normalized_cve = _normalize_cve_id(cve_id)
        page = await self.list_vulnerabilities(
            org_id,
            cve_ids=(normalized_cve,),
            limit=MAX_CVE_SUMMARY_CANDIDATES,
        )
        matches = [item for item in page.items if item.cve_id == normalized_cve]
        if not matches:
            raise Action1ObjectNotFound("Action1 vulnerability was not found")
        if len(matches) != 1 or page.next_offset is not None:
            raise InvalidUpstreamResponse("Action1 returned ambiguous vulnerability evidence")
        return matches[0]

    async def get_vulnerability_detail(
        self,
        org_id: str,
        cve_id: str,
    ) -> VulnerabilityDetail:
        """Read one exact CVE description with bounded free text."""
        normalized_cve = _normalize_cve_id(cve_id)
        detail = await operations.vulnerability(
            self._transport, org_id=org_id, cve_id=normalized_cve
        )
        try:
            returned_cve = _normalize_cve_id(detail.cve_id)
        except ValueError:
            raise InvalidUpstreamResponse("Action1 returned an invalid CVE ID") from None
        if returned_cve != normalized_cve:
            raise InvalidUpstreamResponse("Action1 vulnerability ID does not match the request")
        description = detail.description
        return VulnerabilityDetail(
            cve_id=returned_cve,
            severity=detail.base_severity,
            score=_score(detail.cvss_score),
            published_date=_available_text(detail.published_date),
            description=(description[:MAX_DESCRIPTION_LENGTH] if description is not None else None),
            description_truncated=(
                description is not None and len(description) > MAX_DESCRIPTION_LENGTH
            ),
            vector=detail.vector_string,
            attack_vector=detail.attack_vector,
            attack_complexity=detail.attack_complexity,
            cisa_kev=detail.cisa_kev,
            known_ransomware_use=(
                detail.known_ransomware_use
                if detail.known_ransomware_use in ("Yes", "No")
                else None
            ),
        )

    async def list_affected_endpoints(
        self,
        org_id: str,
        cve_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[VulnerableEndpoint]:
        """Read one bounded page of endpoints affected by an exact CVE."""
        validate_page_limit(limit)
        normalized_cve = _normalize_cve_id(cve_id)
        page = await operations.vulnerability_endpoints(
            self._transport,
            org_id=org_id,
            cve_id=normalized_cve,
            query=ApiVulnerabilityEndpointsQuery.model_validate({"from": offset, "limit": limit}),
        )
        total_items = _required_page_total(
            page.total_items,
            current_offset=offset,
            returned_item_count=len(page.items),
        )
        return bounded_page(
            (_to_vulnerable_endpoint(item) for item in page.items),
            offset=offset,
            limit=limit,
            total_items=total_items,
            has_next=_has_next_page(offset, len(page.items), total_items),
        )


def _to_summary(row: _VulnerabilityRow) -> VulnerabilitySummary:
    try:
        cve_id = _normalize_cve_id(row.cve_id)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned an invalid CVE ID") from None
    software = row.software
    remediable: bool | None = None
    if software is not None:
        availability = [item.available_updates for item in software]
        if any(updates for updates in availability):
            remediable = True
        elif all(updates is not None for updates in availability):
            remediable = False
    nested_partial = software is not None and len(software) > MAX_NESTED_EVIDENCE
    products: list[AffectedProduct] = []
    for item in (software or [])[:MAX_NESTED_EVIDENCE]:
        versions = (item.versions or ())[:MAX_NESTED_EVIDENCE]
        updates = (item.available_updates or [])[:MAX_NESTED_EVIDENCE]
        nested_partial = nested_partial or len(item.versions or ()) > len(versions)
        if item.available_updates is not None:
            nested_partial = nested_partial or len(item.available_updates) > len(updates)
        products.append(
            AffectedProduct(
                product_name=item.product_name,
                platform=item.platform,
                endpoint_count=(
                    int(item.endpoints_count) if item.endpoints_count is not None else None
                ),
                vulnerable_versions=tuple(version.version for version in versions),
                available_remediations=tuple(
                    AvailableRemediation.model_validate(update, from_attributes=True)
                    for update in updates
                ),
                remediation_availability=(
                    None if item.available_updates is None else bool(item.available_updates)
                ),
            )
        )
    return VulnerabilitySummary(
        cve_id=cve_id,
        score=_score(row.cvss_score),
        published_date=_available_text(row.published_date),
        remediation_status=_remediation_status(row),
        remediation_deadline=_available_text(row.remediation_deadline),
        affected_endpoint_count=(
            int(row.endpoints_count) if row.endpoints_count is not None else None
        ),
        cisa_kev=row.cisa_kev,
        remediable=remediable,
        affected_products=tuple(products),
        nested_evidence_partial=nested_partial,
    )


def _to_vulnerable_endpoint(row: _VulnerableEndpointRow) -> VulnerableEndpoint:
    product_names = tuple(item.product_name for item in (row.software or ())[:MAX_NESTED_EVIDENCE])
    return VulnerableEndpoint(
        endpoint_id=row.endpoint_id,
        endpoint_name=row.endpoint_name,
        operating_system=row.operating_system,
        product_names=product_names,
        product_evidence_partial=len(row.software or ()) > len(product_names),
    )


def _available_text(value: str | None) -> str | None:
    return None if value == "N/A" else value


def _score(value: str | float | None) -> float | None:
    if value is None or value == "N/A":
        return None
    try:
        score = float(value)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned an invalid vulnerability score") from None
    if not isfinite(score) or not 0 <= score <= 10:
        raise InvalidUpstreamResponse("Action1 returned an invalid vulnerability score")
    return score


def _remediation_status(row: _VulnerabilityRow) -> RemediationStatus | None:
    value = row.remediation_status
    match value:
        case None | "N/A":
            return None
        case "Due soon":
            return "Due_soon"
        case "Due later":
            return "Not_required_yet"
        case "Control applied":
            return "Compensated"
        case _:
            return value


def _to_remediation(row: _RemediationRow) -> VulnerabilityRemediation:
    comment = row.comment
    actor = row.remediated_by
    return VulnerabilityRemediation(
        remediation_id=row.remediation_id,
        product_name=row.product_name,
        comment=(comment[:MAX_REMEDIATION_COMMENT_LENGTH] if comment is not None else None),
        comment_truncated=(comment is not None and len(comment) > MAX_REMEDIATION_COMMENT_LENGTH),
        creation_date=row.creation_date,
        actor_id=actor.id if actor is not None else None,
        actor_name=(
            actor.display_name[:MAX_ACTOR_NAME_LENGTH]
            if actor is not None and actor.display_name is not None
            else None
        ),
    )


def normalize_cve_filters(cve_ids: tuple[str, ...]) -> tuple[str, ...]:
    if len(cve_ids) > MAX_CVE_FILTERS:
        raise ValueError(f"cve_ids must contain at most {MAX_CVE_FILTERS} values")
    normalized = tuple(_normalize_cve_id(cve_id) for cve_id in cve_ids)
    if len(set(normalized)) != len(normalized):
        raise ValueError("cve_ids must not contain duplicates")
    return normalized


def _normalize_endpoint_filter(endpoint_id: str | None) -> str | None:
    if endpoint_id is None:
        return None
    normalized = endpoint_id.strip()
    if not normalized:
        raise ValueError("endpoint_id must not be blank")
    return normalized


def _normalize_cve_id(cve_id: str) -> str:
    normalized = cve_id.strip().upper()
    if CVE_PATTERN.fullmatch(normalized) is None:
        raise ValueError("CVE IDs must use CVE-YYYY-NNNN format")
    return normalized


def _required_page_total(
    value: str | None, *, current_offset: int, returned_item_count: int
) -> int:
    total = parse_page_total(
        value, current_offset=current_offset, returned_item_count=returned_item_count
    )
    if total is None:
        raise InvalidUpstreamResponse("Action1 abridged page is missing its required total")
    return total


def _has_next_page(offset: int, returned_items: int, total_items: int) -> bool:
    return offset + returned_items < total_items


def validate_remediation_day_range(minimum: int | None, maximum: int | None) -> None:
    if minimum is not None and minimum < 0:
        raise ValueError("remediation_days_min must not be negative")
    if maximum is not None and maximum < 0:
        raise ValueError("remediation_days_max must not be negative")
    if minimum is not None and maximum is not None and minimum > maximum:
        raise ValueError("remediation_days_min must not exceed remediation_days_max")
