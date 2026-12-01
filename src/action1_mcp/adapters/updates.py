"""Adapt Action1 missing-update and update-impact reads."""

import hashlib
import json
from datetime import date
from typing import Protocol

from pydantic import BaseModel

from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import (
    ApiEndpointMissingUpdatesQuery,
    ApiMissingUpdateMac,
    ApiMissingUpdatesQuery,
    ApiMissingUpdateWindows,
    ApiRepositoryPackageQuery,
    ApiUpdateEndpointsQuery,
)
from action1_mcp.action1_api.generated.models import ApiMissingUpdate as _MissingUpdateRow
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.exceptions import Action1ObjectNotFound, InvalidUpstreamResponse
from action1_mcp.limits import (
    DEFAULT_PAGE_LIMIT,
    MAX_EVIDENCE_MEMBERS,
    MAX_PAGE_BYTES,
    json_size,
    validate_page_limit,
)
from action1_mcp.mcp_models.updates import (
    ApprovalStatusFilter,
    MissingUpdate,
    OnlyLatestFilter,
    ScopedApproval,
    SecuritySeverity,
    UpdateAffectedEndpoint,
    UpdateVersionEvidence,
    validate_sla_day_range,
)
from action1_mcp.pagination import (
    Page,
    Snapshot,
    StaleContinuation,
    UpdateContinuation,
    page_has_next,
    parse_page_total,
    project_page,
)


class UpdatePage(Page[MissingUpdate]):
    """An update page with an optional continuation inside its final source row."""

    continuation: UpdateContinuation | None = None


class UpdateVersionPage(Snapshot[UpdateVersionEvidence]):
    """A repository-version CVE fragment and its source identity."""

    fingerprint: str


class UpdateReader(Protocol):
    """Narrow update reads consumed by MCP update tools."""

    async def list_missing_updates(
        self,
        org_id: str,
        *,
        endpoint_id: str | None = None,
        severity: SecuritySeverity | None = None,
        approval_status: ApprovalStatusFilter | None = None,
        released_since: str | None = None,
        sla_start_day: int | None = None,
        sla_end_day: int | None = None,
        only_latest: OnlyLatestFilter | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
        cve_offset: int = 0,
        fingerprint: str | None = None,
    ) -> UpdatePage: ...

    async def get_update_version(
        self,
        org_id: str,
        package_id: str,
        version_id: str,
        *,
        cve_offset: int | None = 0,
        fingerprint: str | None = None,
    ) -> UpdateVersionPage: ...

    async def list_affected_endpoints(
        self,
        org_id: str,
        package_id: str,
        version_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[UpdateAffectedEndpoint]: ...


class UpdateAdapter:
    """Read missing updates through generated Action1 operations."""

    def __init__(self, transport: Action1Transport) -> None:
        self._transport = transport

    async def list_missing_updates(
        self,
        org_id: str,
        *,
        endpoint_id: str | None = None,
        severity: SecuritySeverity | None = None,
        approval_status: ApprovalStatusFilter | None = None,
        released_since: str | None = None,
        sla_start_day: int | None = None,
        sla_end_day: int | None = None,
        only_latest: OnlyLatestFilter | None = None,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
        cve_offset: int = 0,
        fingerprint: str | None = None,
    ) -> UpdatePage:
        """Read one bounded missing-update page using documented upstream filters."""
        validate_page_limit(limit)
        minimum_release_date = parse_date_filter(released_since)
        minimum_sla_day, maximum_sla_day = validate_sla_day_range(
            sla_start_day,
            sla_end_day,
        )
        validate_update_route(endpoint_id, minimum_sla_day, maximum_sla_day, only_latest)
        values = {
            "from": offset,
            "limit": limit,
            "security_severity": severity,
            "approval_status": approval_status,
        }
        if endpoint_id is not None:
            page = await operations.endpoint_missing_updates(
                self._transport,
                org_id=org_id,
                endpoint_id=endpoint_id,
                query=ApiEndpointMissingUpdatesQuery.model_validate(values),
            )
        else:
            page = await operations.missing_updates(
                self._transport,
                org_id=org_id,
                query=ApiMissingUpdatesQuery.model_validate(
                    {
                        **values,
                        "update_sla_start_day": str(sla_start_day)
                        if sla_start_day is not None
                        else None,
                        "update_sla_end_day": str(sla_end_day) if sla_end_day is not None else None,
                        "only_latest": only_latest.lower() if only_latest is not None else None,
                    }
                ),
            )
        total = parse_page_total(
            page.total_items, current_offset=offset, returned_item_count=len(page.items)
        )
        has_next = page_has_next(page)
        if not page.items and fingerprint is not None:
            raise StaleContinuation()
        if has_next and not page.items:
            raise InvalidUpstreamResponse("Action1 returned an empty update continuation")
        retained: list[MissingUpdate] = []
        size = 2
        population = None if minimum_release_date is not None else total

        def result(position: UpdateContinuation | None) -> UpdatePage:
            return UpdatePage(
                items=retained,
                next_offset=position.offset if position is not None else None,
                total_items=population,
                continuation=position,
            )

        for index, row in enumerate(page.items):
            current_fingerprint = _fingerprint(row)
            if index == 0 and fingerprint is not None and fingerprint != current_fingerprint:
                raise StaleContinuation()
            item = _to_missing_update(row)
            if (
                minimum_release_date is not None
                and item.release_date is not None
                and (date.fromisoformat(item.release_date) < minimum_release_date)
            ):
                continue
            position = UpdateContinuation(offset=offset + index)
            if len(retained) >= limit:
                return result(position)
            cves = _split_cves(row.versions[0].security_cves)
            fragment = _cve_fragment(
                item,
                cves,
                offset=cve_offset if index == 0 else 0,
                max_bytes=MAX_PAGE_BYTES - size - bool(retained),
            )
            if fragment is None:
                if not retained:
                    raise InvalidUpstreamResponse("Action1 update exceeds its byte budget")
                return result(position)
            item, next_cve = fragment
            retained.append(item)
            size += json_size(item) + (len(retained) > 1)
            if next_cve is not None:
                return result(
                    UpdateContinuation(
                        offset=offset + index,
                        cve_offset=next_cve,
                        fingerprint=current_fingerprint,
                    )
                )
        return result(UpdateContinuation(offset=offset + len(page.items)) if has_next else None)

    async def get_update_version(
        self,
        org_id: str,
        package_id: str,
        version_id: str,
        *,
        cve_offset: int | None = 0,
        fingerprint: str | None = None,
    ) -> UpdateVersionPage:
        """Select one exact version from a repository package's documented version field."""
        package = await operations.repository_package(
            self._transport,
            org_id=org_id,
            package_id=package_id,
            query=ApiRepositoryPackageQuery.model_validate({"fields": "versions"}),
        )
        if package.id != package_id:
            raise InvalidUpstreamResponse(
                "Action1 repository package ID does not match the request"
            )
        if package.versions is None:
            raise InvalidUpstreamResponse("Action1 repository package has no requested versions")
        matches = [row for row in package.versions if row.id == version_id]
        if not matches:
            if fingerprint is not None:
                raise StaleContinuation()
            raise Action1ObjectNotFound("Action1 update version was not found")
        if len(matches) != 1:
            raise InvalidUpstreamResponse("Action1 repository package has duplicate version IDs")
        version = matches[0]
        current_fingerprint = _fingerprint(version, identity=package_id)
        if fingerprint is not None and fingerprint != current_fingerprint:
            raise StaleContinuation()
        cves = _split_cves(version.security_cves)
        evidence = UpdateVersionEvidence(
            package_id=package_id,
            version_id=version.id,
            version=version.version,
            release_date=version.release_date or None,
            update_type=version.update_type,
            security_severity=version.security_severity,
            scoped_approvals=tuple(
                ScopedApproval.model_validate(item, from_attributes=True)
                for item in (version.scoped_approvals or ())
            ),
            security_cves_total=_cve_total(version.security_cves, cves),
            minimum_agent_version=version.minimum_agent_version,
        )
        fragment = _cve_fragment(
            evidence,
            cves,
            offset=len(cves) if cve_offset is None else cve_offset,
            max_bytes=MAX_PAGE_BYTES // 2,
        )
        if fragment is None:
            raise InvalidUpstreamResponse("Action1 update version exceeds its byte budget")
        data, next_cve = fragment
        return UpdateVersionPage(data=data, next_offset=next_cve, fingerprint=current_fingerprint)

    async def list_affected_endpoints(
        self,
        org_id: str,
        package_id: str,
        version_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[UpdateAffectedEndpoint]:
        """Read one bounded page of endpoints missing an exact update version."""
        validate_page_limit(limit)
        page = await operations.update_endpoints(
            self._transport,
            org_id=org_id,
            package_id=package_id,
            version_id=version_id,
            query=ApiUpdateEndpointsQuery.model_validate({"from": offset, "limit": limit}),
        )
        return project_page(
            page,
            (
                UpdateAffectedEndpoint(
                    endpoint_id=item.id,
                    endpoint_name=item.name,
                    installed_version=item.installed_version,
                )
                for item in page.items
            ),
            offset=offset,
            limit=limit,
        )


def _to_missing_update(
    row: _MissingUpdateRow | ApiMissingUpdateWindows | ApiMissingUpdateMac,
) -> MissingUpdate:
    if len(row.versions) != 1:
        raise InvalidUpstreamResponse("Action1 missing-update row must contain one version")
    version = row.versions[0]
    if version.release_date:
        try:
            parse_date_filter(version.release_date)
        except ValueError:
            raise InvalidUpstreamResponse(
                "Action1 missing-update release date is invalid"
            ) from None
    cves = _split_cves(version.security_cves)
    return MissingUpdate(
        package_id=row.id,
        version_id=version.id,
        name=row.name,
        version=version.version,
        outdated_version=version.version_outdated,
        update_type=version.update_type,
        security_severity=version.security_severity,
        approval_status=version.approval_status or None,
        scoped_approvals=tuple(
            ScopedApproval.model_validate(item, from_attributes=True)
            for item in (version.scoped_approvals or ())
        ),
        release_date=version.release_date or None,
        sla_deadline=version.update_sla_deadline,
        sla_status=version.update_sla_status or None,
        reboot_needed=row.reboot_needed,
        security_cves_total=_cve_total(version.security_cves, cves),
        organization_ids=tuple(row.organization_ids or ()),
    )


def _fingerprint(value: BaseModel, *, identity: str | None = None) -> str:
    payload = json.dumps(
        [identity, value.model_dump(mode="json", by_alias=True)],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def _cve_fragment[T: MissingUpdate | UpdateVersionEvidence](
    item: T, cves: tuple[str, ...], *, offset: int, max_bytes: int
) -> tuple[T, int | None] | None:
    if offset < 0 or offset > len(cves):
        raise StaleContinuation()
    values = item.model_dump() | {"security_cves_offset": offset}
    size = json_size(values)
    if size > max_bytes:
        return None
    retained: list[str] = []
    for cve in cves[offset:]:
        next_size = size + json_size(cve) + bool(retained)
        if next_size > max_bytes or len(retained) >= MAX_EVIDENCE_MEMBERS:
            if not retained:
                return None
            break
        retained.append(cve)
        size = next_size
    end = offset + len(retained)
    evidence = type(item).model_validate(
        values
        | {
            "security_cves": tuple(retained),
            "security_cves_partial": offset > 0 or end < len(cves),
        }
    )
    return evidence, end if end < len(cves) else None


def _cve_total(value: str | None, cves: tuple[str, ...]) -> int | None:
    return None if value is None or value.strip() in {"Unknown", "Calculating..."} else len(cves)


def _split_cves(value: str | None) -> tuple[str, ...]:
    if value is None or value.strip() in {"Unknown", "Calculating..."}:
        return ()
    return tuple(part.strip().upper() for part in value.split(",") if part.strip())


def parse_date_filter(value: str | None) -> date | None:
    if value is None:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise ValueError("released_since and release dates must use YYYY-MM-DD") from error


def validate_update_route(
    endpoint_id: str | None,
    minimum_sla_day: int | None,
    maximum_sla_day: int | None,
    only_latest: OnlyLatestFilter | None,
) -> None:
    if endpoint_id is not None and (
        minimum_sla_day is not None or maximum_sla_day is not None or only_latest is not None
    ):
        raise ValueError(
            "sla_start_day, sla_end_day, and only_latest are unavailable for endpoint reads"
        )
