"""Select the customer API from the authenticated enterprise response."""

from typing import Literal, cast

import httpx2

from action1_mcp.action1_api.response_body import response_object
from action1_mcp.exceptions import InvalidUpstreamResponse

type ApiVersion = Literal["3.0", "4.0"]


def enterprise_version(response: httpx2.Response) -> ApiVersion:
    if response.status_code == 404:
        return "3.0"
    if response.status_code != 200:
        raise InvalidUpstreamResponse("Unexpected Action1 enterprise response status")
    payload = response_object(response)
    if not isinstance(payload, dict):
        raise InvalidUpstreamResponse("Expected an Action1 enterprise object")
    match cast(dict[str, object], payload):
        case {"etp_enabled": "yes"}:
            return "4.0"
        case {"etp_enabled": "no"}:
            return "3.0"
        case {"etp_enabled": flag} if flag is not None:
            raise InvalidUpstreamResponse("Unexpected Action1 ETP status")
        case {"type": "Enterprise", "id": str(identity)} if identity.strip():
            return "3.0"
        case _:
            raise InvalidUpstreamResponse("Action1 API version could not be determined")
