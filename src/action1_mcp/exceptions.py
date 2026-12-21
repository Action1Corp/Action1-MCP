"""Domain exceptions raised while communicating with Action1."""


class Action1MCPError(Exception):
    """Base class for failures presented by Action1 MCP operations."""


class AuthenticationFailed(Action1MCPError):
    """Action1 rejected the configured API credentials or access token."""


class PermissionDenied(Action1MCPError):
    """The configured Action1 credential lacks a required permission."""


class InvalidRequestPath(Action1MCPError):
    """A request path cannot remain inside the configured API prefix."""


class InvalidAction1Request(Action1MCPError):
    """Action1 rejected a malformed or unsupported request."""


class Action1ObjectNotFound(Action1MCPError):
    """The requested Action1 object does not exist in the allowed scope."""


class Action1ObjectAmbiguous(Action1MCPError):
    """An exact-name lookup matched multiple Action1 objects."""


class Action1RequestRejected(Action1MCPError):
    """Action1 rejected a request for a sanitized, uncategorized reason."""


class RateLimited(Action1MCPError):
    """Local admission or an upstream response reached the Action1 rate limit."""

    def __init__(self, retry_after_seconds: float | None = None, *, upstream: bool = False) -> None:
        super().__init__("Action1 API request was rate limited")
        self.retry_after_seconds = retry_after_seconds
        self.upstream = upstream


class UpstreamUnavailable(Action1MCPError):
    """The Action1 API could not provide a reliable response."""


class InvalidUpstreamResponse(Action1MCPError):
    """Action1 returned a response that does not match its documented contract."""


class OversizedObject(InvalidUpstreamResponse):
    """A data GET exceeded the aggregate JSON node budget."""


class OversizedPage(InvalidUpstreamResponse):
    """A successful paged request exceeded the HTTP budget at a reducible limit."""


class ReadinessValidationFailed(Action1MCPError):
    """Configured Action1 identity or organization scope failed readiness validation."""
