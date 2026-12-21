"""Adapt Action1 missing-update and update-impact reads."""

import hashlib
import json
from datetime import date
from typing import Protocol
from urllib.parse import quote, urlsplit

from pydantic import BaseModel

from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import (
    ApiEndpointMissingUpdatesQuery,
    ApiMissingUpdateMac,
    ApiMissingUpdatesQuery,
    ApiMissingUpdateWindows,
    ApiRepositoryPackageQuery,
    ApiRepositoryVersion,
    ApiRepositoryVersionResponse,
    ApiUpdateEndpointsQuery,
)
from action1_mcp.action1_api.generated.models import ApiMissingUpdate as _MissingUpdateRow
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.references import validated_action1_reference_path
from action1_mcp.exceptions import Action1ObjectNotFound, InvalidUpstreamResponse, OversizedObject
from action1_mcp.limits import (
    DEFAULT_PAGE_LIMIT,
    page_budget,
    page_item_size,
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
    PageBuffer,
    Snapshot,
    StaleContinuation,
    UpdateContinuation,
    page_window,
    project_page,
)


class PackageMismatch(InvalidUpstreamResponse):
    """The package lookup returned an identity other than the requested one."""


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
        max_bytes: int | None = None,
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
        if not page.items and fingerprint is not None:
            raise StaleContinuation()
        total, has_next = page_window(page, offset, limit)
        if has_next and not page.items:
            raise InvalidUpstreamResponse("Action1 returned an empty update continuation")
        retained = PageBuffer[MissingUpdate](page_budget(org_id), limit)
        population = None if minimum_release_date is not None else total

        def result(position: UpdateContinuation | None) -> UpdatePage:
            return UpdatePage(
                items=retained.items,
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
            fragment = _cve_fragment(
                item,
                _parse_cves(row.versions[0].security_cves),
                offset=cve_offset if index == 0 else 0,
                max_bytes=retained.available,
            )
            if fragment is None or not retained.append(fragment[0]):
                if not retained.items:
                    raise InvalidUpstreamResponse("Action1 update exceeds its byte budget")
                return result(UpdateContinuation(offset=offset + index))
            _, next_cve = fragment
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
        """Verify version evidence before projecting a bounded CVE fragment."""
        try:
            version = await self._repository_version(org_id, package_id, version_id)
        except Action1ObjectNotFound, PackageMismatch:
            if fingerprint is not None:
                raise StaleContinuation() from None
            raise
        evidence = UpdateVersionEvidence(
            package_id=package_id,
            version_id=version.id,
            version=version.version,
            release_date=_release_date(version.release_date),
            update_type=version.update_type,
            security_severity=version.security_severity,
            scoped_approvals=tuple(
                ScopedApproval.model_validate(item, from_attributes=True)
                for item in (version.scoped_approvals or ())
            ),
            minimum_agent_version=version.minimum_agent_version,
        )
        cves = _parse_cves(version.security_cves)
        current_fingerprint = _fingerprint(evidence, cves=cves)
        if fingerprint is not None and fingerprint != current_fingerprint:
            raise StaleContinuation()
        fragment = _cve_fragment(
            evidence,
            cves,
            offset=cve_offset,
            max_bytes=page_budget() // 2,
        )
        if fragment is None:
            raise InvalidUpstreamResponse("Action1 update version exceeds its byte budget")
        data, next_cve = fragment
        return UpdateVersionPage(data=data, next_offset=next_cve, fingerprint=current_fingerprint)

    async def _repository_version(
        self, org_id: str, package_id: str, version_id: str
    ) -> ApiRepositoryVersion | ApiRepositoryVersionResponse:
        try:
            package = await operations.repository_package(
                self._transport,
                org_id=org_id,
                package_id=package_id,
                query=ApiRepositoryPackageQuery.model_validate({"fields": "versions"}),
            )
        except OversizedObject:
            return await self._exact_version(org_id, package_id, version_id)
        if package.id != package_id:
            raise PackageMismatch("Action1 repository package ID does not match the request")
        if package.versions is None:
            raise InvalidUpstreamResponse("Action1 repository package has no requested versions")
        matches = [row for row in package.versions if row.id == version_id]
        if len(matches) > 1:
            raise InvalidUpstreamResponse("Action1 repository package has duplicate version IDs")
        if not matches:
            raise Action1ObjectNotFound("Action1 update version was not found")
        return matches[0]

    async def _exact_version(
        self, org_id: str, package_id: str, version_id: str
    ) -> ApiRepositoryVersionResponse:
        version = await operations.repository_version(
            self._transport, org_id=org_id, package_id=package_id, version_id=version_id
        )
        if version.id != version_id:
            raise InvalidUpstreamResponse("Action1 returned a different version")
        if version.self is not None:
            base = self._transport.api_base_url
            path = validated_action1_reference_path(
                version.self, api_base_url=base, category="repository version"
            )
            expected = {
                f"{urlsplit(base).path}/software-repository/{scope}"
                f"/{quote(package_id, safe='')}/versions/{quote(version_id, safe='')}"
                for scope in (quote(org_id, safe=""), "all")
            }
            if path not in expected:
                raise InvalidUpstreamResponse("Action1 returned a different version reference")
        return version

    async def list_affected_endpoints(
        self,
        org_id: str,
        package_id: str,
        version_id: str,
        *,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
        max_bytes: int | None = None,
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
            max_bytes=max_bytes,
            offset=offset,
            limit=limit,
        )


def _to_missing_update(
    row: _MissingUpdateRow | ApiMissingUpdateWindows | ApiMissingUpdateMac,
) -> MissingUpdate:
    if len(row.versions) != 1:
        raise InvalidUpstreamResponse("Action1 missing-update row must contain one version")
    version = row.versions[0]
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
        release_date=_release_date(version.release_date),
        sla_deadline=version.update_sla_deadline,
        sla_status=version.update_sla_status or None,
        reboot_needed=row.reboot_needed,
        organization_ids=tuple(row.organization_ids or ()),
    )


def _fingerprint(value: BaseModel, *, cves: tuple[str, ...] | None = None) -> str:
    payload = json.dumps(
        [cves, value.model_dump(mode="json", by_alias=True)],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def _parse_cves(raw: str | None) -> tuple[str, ...] | None:
    if raw is None or raw.strip() in {"Unknown", "Calculating..."}:
        return None
    return tuple(part.strip().upper() for part in raw.split(",") if part.strip())


def _cve_fragment[T: MissingUpdate | UpdateVersionEvidence](
    item: T, cves: tuple[str, ...] | None, *, offset: int | None, max_bytes: int
) -> tuple[T, int | None] | None:
    total = None if cves is None else len(cves)
    cves = cves or ()
    if offset is None:
        offset = len(cves)
    if offset < 0 or offset > len(cves):
        raise StaleContinuation()
    values = item.model_dump()
    values["cves"].update(offset=offset, total=total)
    available = max_bytes - page_item_size(values)
    if available < 0:
        return None
    retained = PageBuffer[str](available + page_item_size(values["cves"]["ids"]))
    for cve in cves[offset:]:
        if not retained.append(cve):
            if not retained.items:
                return None
            break
    end = offset + len(retained.items)
    values["cves"]["ids"] = tuple(retained.items)
    return type(item).model_validate(values), end if end < len(cves) else None


def _release_date(value: str | None) -> str | None:
    if not value:
        return None
    try:
        parse_date_filter(value)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned an invalid release date") from None
    return value


def parse_date_filter(value: str | None) -> date | None:
    if value is None:
        return None
    try:
        parsed = date.fromisoformat(value)
        if parsed.isoformat() != value:
            raise ValueError
        return parsed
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
