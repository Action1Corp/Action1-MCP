"""Credential-safe public dispositions for anticipated Action1 failures."""

from math import isfinite

from action1_mcp.exceptions import (
    Action1ObjectAmbiguous,
    Action1ObjectNotFound,
    Action1RequestRejected,
    AuthenticationFailed,
    InvalidAction1Request,
    InvalidRequestPath,
    InvalidUpstreamResponse,
    PermissionDenied,
    RateLimited,
    ReadinessValidationFailed,
    UpstreamUnavailable,
)
from action1_mcp.mcp_models.failures import FailureDisposition
from action1_mcp.mcp_tools.validation import CallerInputError


def failure_disposition(error: Exception) -> FailureDisposition | None:
    if isinstance(error, (CallerInputError, InvalidRequestPath)):
        return FailureDisposition(category="caller_input", terminal=True)
    if isinstance(error, AuthenticationFailed):
        return FailureDisposition(category="authentication", terminal=True)
    if isinstance(error, PermissionDenied):
        return FailureDisposition(category="authorization", terminal=True)
    if isinstance(error, Action1ObjectNotFound):
        return FailureDisposition(category="not_found", terminal=True)
    if isinstance(error, Action1ObjectAmbiguous):
        return FailureDisposition(category="ambiguous", terminal=True)
    if isinstance(error, (InvalidAction1Request, Action1RequestRejected)):
        return FailureDisposition(category="upstream_request", terminal=True)
    if isinstance(error, InvalidUpstreamResponse):
        return FailureDisposition(category="upstream_contract", terminal=True)
    if isinstance(error, RateLimited):
        if (
            error.retry_after_seconds is not None
            and isfinite(error.retry_after_seconds)
            and error.retry_after_seconds >= 0
        ):
            return FailureDisposition(
                category="rate_limited",
                retry_after=error.retry_after_seconds,
            )
        return FailureDisposition(category="rate_limited", retryable=True)
    if isinstance(error, UpstreamUnavailable):
        return FailureDisposition(category="upstream_unavailable", retryable=True)
    if isinstance(error, ReadinessValidationFailed):
        return FailureDisposition(category="readiness", terminal=True)
    return None
