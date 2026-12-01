"""Validate upstream evidence references without following their URLs."""

from urllib.parse import SplitResult, urlsplit

from action1_mcp.exceptions import InvalidUpstreamResponse


def parse_reference_url(value: str) -> SplitResult:
    try:
        return urlsplit(value)
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned an invalid URL reference") from None


def validated_action1_reference_path(
    value: str,
    *,
    api_base_url: str,
    category: str,
) -> str:
    """Return a relative or same-origin Action1 reference path without following the URL."""
    parsed = parse_reference_url(value)
    if parsed.query or parsed.fragment:
        raise InvalidUpstreamResponse(f"Action1 returned an invalid {category} reference")
    if parsed.scheme or parsed.netloc:
        expected = urlsplit(api_base_url)
        if (
            not parsed.scheme
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or _origin(parsed) != _origin(expected)
        ):
            raise InvalidUpstreamResponse(f"Action1 returned an invalid {category} reference")
    return parsed.path


def _origin(parsed: SplitResult) -> tuple[str, str | None, int | None]:
    try:
        port = parsed.port
    except ValueError:
        raise InvalidUpstreamResponse("Action1 returned an invalid URL reference") from None
    if port is None:
        port = {"http": 80, "https": 443}.get(parsed.scheme.casefold())
    hostname = parsed.hostname.casefold() if parsed.hostname is not None else None
    return parsed.scheme.casefold(), hostname, port
