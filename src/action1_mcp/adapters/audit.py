"""Adapt scoped and time-bounded Action1 audit evidence for MCP."""

from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Protocol

from pydantic import TypeAdapter, ValidationError

from action1_mcp.action1_api.contracts import ACTION1_TIMESTAMP_FORMAT
from action1_mcp.action1_api.generated import operations
from action1_mcp.action1_api.generated.models import ApiAuditEvent as _AuditRow
from action1_mcp.action1_api.generated.models import ApiAuditEventsQuery
from action1_mcp.action1_api.transport import Action1Transport
from action1_mcp.adapters.references import parse_reference_url
from action1_mcp.exceptions import InvalidUpstreamResponse
from action1_mcp.limits import DEFAULT_PAGE_LIMIT, validate_page_limit
from action1_mcp.mcp_models.audit import AuditEvent, AuditEventName, AuditEventType
from action1_mcp.pagination import Page, project_page

MAX_AUDIT_EVENT_FILTERS = 20
MAX_AUDIT_WINDOW = timedelta(days=31)
MAX_DETAIL_KEYS = 20
MAX_DETAIL_KEY_LENGTH = 100
MAX_TEXT_LENGTH = 500


class AuditReader(Protocol):
    """Narrow audit reads consumed by the MCP audit tool."""

    async def list_audit_events(
        self,
        allowed_org_ids: tuple[str, ...],
        *,
        org_id: str | None,
        actor: str | None,
        events: tuple[AuditEventType, ...],
        time_from: str,
        time_to: str,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AuditEvent]: ...


class AuditAdapter:
    """Read enterprise audit pages and enforce configured scope locally."""

    def __init__(self, transport: Action1Transport) -> None:
        self._transport = transport

    async def list_audit_events(
        self,
        allowed_org_ids: tuple[str, ...],
        *,
        org_id: str | None,
        actor: str | None,
        events: tuple[AuditEventType, ...],
        time_from: str,
        time_to: str,
        offset: int = 0,
        limit: int = DEFAULT_PAGE_LIMIT,
    ) -> Page[AuditEvent]:
        """Read one bounded audit page and discard out-of-scope enterprise rows."""
        validate_page_limit(limit)
        allowed_scope = _resolve_scope(allowed_org_ids, org_id)
        start, end = validate_time_window(time_from, time_to)
        normalized_actor = _normalize_optional_text(actor, "actor")
        normalized_events = validate_events(events)
        page = await operations.audit_events(
            self._transport,
            query=ApiAuditEventsQuery.model_validate(
                {
                    "timefrom": time_from,
                    "timeto": time_to,
                    "from": offset,
                    "limit": limit,
                    **({"event": ",".join(normalized_events)} if normalized_events else {}),
                    **({"filter": normalized_actor} if normalized_actor is not None else {}),
                }
            ),
        )

        def visible_rows() -> Iterator[AuditEvent | None]:
            for item in page.items:
                if item.org_id is None or item.org_id not in allowed_scope:
                    yield None
                    continue
                if normalized_events and item.event not in normalized_events:
                    yield None
                    continue
                try:
                    timestamp = _parse_timestamp(item.timestamp, "audit event timestamp")
                except ValueError:
                    raise InvalidUpstreamResponse(
                        "Action1 returned an invalid audit event timestamp"
                    ) from None
                if not start <= timestamp <= end:
                    yield None
                    continue
                if normalized_actor is not None and not _matches_actor(item, normalized_actor):
                    yield None
                    continue
                yield _to_audit_event(item)

        return project_page(
            page,
            visible_rows(),
            offset=offset,
            limit=limit,
            filtered=True,
            allow_lower_bound=True,
            scope_id=lambda event: event.org_id,
        )


def _to_audit_event(item: _AuditRow) -> AuditEvent:
    raw_keys = sorted(item.details) if isinstance(item.details, dict) else []
    detail_keys = tuple(key[:MAX_DETAIL_KEY_LENGTH] for key in raw_keys[:MAX_DETAIL_KEYS])
    if len(set(detail_keys)) != len(detail_keys):
        raise InvalidUpstreamResponse("Action1 audit detail keys collide after bounding")
    return AuditEvent(
        event_id=item.id,
        event=_event_name(item.event),
        timestamp=item.timestamp,
        org_id=item.org_id or "",
        org_name=_bound_text(item.org_name),
        actor_id=_bound_text(item.user_id),
        actor_name=_bound_text(item.user_name),
        object_name=_bound_text(item.object_name),
        object_path=_safe_object_path(item.object_url),
        status=_bound_text(item.status_message),
        detail_keys=detail_keys,
        details_partial=(
            isinstance(item.details, str)
            or len(raw_keys) > len(detail_keys)
            or any(len(key) > MAX_DETAIL_KEY_LENGTH for key in raw_keys)
        ),
    )


def _resolve_scope(
    allowed_org_ids: tuple[str, ...],
    org_id: str | None,
) -> frozenset[str]:
    allowed = frozenset(allowed_org_ids)
    if not allowed:
        raise ValueError("audit access requires at least one configured organization")
    if org_id is None:
        return allowed
    normalized_org_id = org_id.strip()
    if not normalized_org_id or normalized_org_id not in allowed:
        raise ValueError("organization is not in the configured allowlist")
    return frozenset({normalized_org_id})


def _event_name(value: str) -> str:
    try:
        return TypeAdapter[str](AuditEventName).validate_python(value)
    except ValidationError:
        raise InvalidUpstreamResponse("Action1 returned an invalid audit event name") from None


def validate_time_window(time_from: str, time_to: str) -> tuple[datetime, datetime]:
    start = _parse_timestamp(time_from, "time_from")
    end = _parse_timestamp(time_to, "time_to")
    if start >= end:
        raise ValueError("time_from must be before time_to")
    if end - start > MAX_AUDIT_WINDOW:
        raise ValueError(f"audit time window must not exceed {MAX_AUDIT_WINDOW.days} days")
    return start, end


def _parse_timestamp(value: str, name: str) -> datetime:
    try:
        return datetime.strptime(value, ACTION1_TIMESTAMP_FORMAT)
    except ValueError as error:
        raise ValueError(f"{name} must use YYYY-MM-DD_HH-MM-SS") from error


def _matches_actor(item: _AuditRow, actor: str) -> bool:
    normalized_actor = actor.casefold()
    return any(
        normalized_actor in value.casefold()
        for value in (item.user_id, item.user_name)
        if value is not None
    )


def validate_events(events: tuple[AuditEventType, ...]) -> tuple[AuditEventType, ...]:
    if len(events) > MAX_AUDIT_EVENT_FILTERS:
        raise ValueError(f"events must contain at most {MAX_AUDIT_EVENT_FILTERS} values")
    if len(set(events)) != len(events):
        raise ValueError("events must not contain duplicates")
    return events


def _safe_object_path(value: str | None) -> str | None:
    if value is None:
        return None
    path = parse_reference_url(value).path
    return path[:MAX_TEXT_LENGTH] if path else None


def _bound_text(value: str | None) -> str | None:
    return value[:MAX_TEXT_LENGTH] if value is not None else None


def _normalize_optional_text(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    normalized = value.strip()
    if not normalized:
        raise ValueError(f"{name} must not be blank")
    return normalized
