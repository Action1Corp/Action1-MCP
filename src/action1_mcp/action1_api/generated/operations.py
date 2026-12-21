"""Generated API operations. Do not edit."""

from urllib.parse import quote

from pydantic import TypeAdapter

from action1_mcp.action1_api.contracts import (
    FormObjectWriter,
    JsonObjectReader,
    JsonPageReader,
    PagePrefix,
    validate_response,
)
from action1_mcp.action1_api.generated.models import (
    ApiAuditEventsQuery,
    ApiAuditEventsResponse,
    ApiCurrentUser,
    ApiDeploymentStatusesQuery,
    ApiDeploymentStatusesResponse,
    ApiEndpoint,
    ApiEndpointGroup,
    ApiEndpointMissingUpdatesQuery,
    ApiEndpointMissingUpdatesResponse,
    ApiEndpointResultsQuery,
    ApiEndpointResultsResponse,
    ApiEndpointSoftwareQuery,
    ApiEndpointSoftwareResponse,
    ApiEndpointsQuery,
    ApiEndpointsResponse,
    ApiEndpointStepsQuery,
    ApiEndpointStepsResponse,
    ApiGroupMembersQuery,
    ApiGroupMembersResponse,
    ApiGroupsQuery,
    ApiGroupsResponse,
    ApiInstance,
    ApiInstancesQuery,
    ApiInstancesResponse,
    ApiMissingUpdatesQuery,
    ApiMissingUpdatesResponse,
    ApiOrganizationsQuery,
    ApiOrganizationsResponse,
    ApiRemediationsQuery,
    ApiRemediationsResponse,
    ApiReportDataQuery,
    ApiReportDataResponse,
    ApiReportDrilldownQuery,
    ApiReportDrilldownResponse,
    ApiReportErrorsQuery,
    ApiReportErrorsResponse,
    ApiReportsQuery,
    ApiReportsResponse,
    ApiRepositoryPackage,
    ApiRepositoryPackageQuery,
    ApiRepositoryVersionResponse,
    ApiSchedule,
    ApiSchedulesQuery,
    ApiSchedulesResponse,
    ApiSearchQuery,
    ApiSearchResponse,
    ApiSoftwareInventoryQuery,
    ApiSoftwareInventoryResponse,
    ApiTokenRequest,
    ApiTokenResponse,
    ApiUpdateEndpointsQuery,
    ApiUpdateEndpointsResponse,
    ApiVulnerabilitiesQuery,
    ApiVulnerabilitiesResponse,
    ApiVulnerabilityDetail,
    ApiVulnerabilityEndpointsQuery,
    ApiVulnerabilityEndpointsResponse,
)


async def token(transport: FormObjectWriter, *, body: ApiTokenRequest) -> ApiTokenResponse:
    payload = await transport.post_form_object(
        "/oauth2/token", data={"client_id": body.client_id, "client_secret": body.client_secret}
    )
    return validate_response(payload, ApiTokenResponse)


async def current_user(transport: JsonObjectReader) -> ApiCurrentUser:
    payload = await transport.get_json_object("/me")
    return validate_response(payload, ApiCurrentUser)


async def organizations(
    transport: JsonObjectReader, *, query: ApiOrganizationsQuery | None = None
) -> ApiOrganizationsResponse:
    payload = await transport.get_json_object(
        "/organizations",
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiOrganizationsResponse)


async def search(
    transport: JsonObjectReader, *, org_id: str, query: ApiSearchQuery
) -> ApiSearchResponse:
    payload = await transport.get_json_object(
        (f"/search/{quote(org_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True),
    )
    return validate_response(payload, ApiSearchResponse)


async def endpoints(
    transport: JsonPageReader, *, org_id: str, query: ApiEndpointsQuery | None = None
) -> PagePrefix[ApiEndpointsResponse]:
    payload, count = await transport.get_json_page(
        (f"/endpoints/managed/{quote(org_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return PagePrefix(validate_response(payload, ApiEndpointsResponse), count)


async def endpoint(transport: JsonObjectReader, *, org_id: str, endpoint_id: str) -> ApiEndpoint:
    payload = await transport.get_json_object(
        f"/endpoints/managed/{quote(org_id, safe='')}/{quote(endpoint_id, safe='')}"
    )
    return validate_response(payload, ApiEndpoint)


async def endpoint_missing_updates(
    transport: JsonObjectReader,
    *,
    org_id: str,
    endpoint_id: str,
    query: ApiEndpointMissingUpdatesQuery | None = None,
) -> ApiEndpointMissingUpdatesResponse:
    payload = await transport.get_json_object(
        (
            f"/endpoints"
            f"/managed"
            f"/{quote(org_id, safe='')}"
            f"/{quote(endpoint_id, safe='')}"
            f"/missing-updates"
        ),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiEndpointMissingUpdatesResponse)


async def groups(
    transport: JsonObjectReader, *, org_id: str, query: ApiGroupsQuery | None = None
) -> ApiGroupsResponse:
    payload = await transport.get_json_object(
        (f"/endpoints/groups/{quote(org_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiGroupsResponse)


async def group_members(
    transport: JsonPageReader,
    *,
    org_id: str,
    group_id: str,
    query: ApiGroupMembersQuery | None = None,
) -> PagePrefix[ApiGroupMembersResponse]:
    payload, count = await transport.get_json_page(
        (f"/endpoints/groups/{quote(org_id, safe='')}/{quote(group_id, safe='')}/contents"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return PagePrefix(validate_response(payload, ApiGroupMembersResponse), count)


async def software_inventory(
    transport: JsonObjectReader, *, org_id: str, query: ApiSoftwareInventoryQuery | None = None
) -> ApiSoftwareInventoryResponse:
    payload = await transport.get_json_object(
        (f"/installed-software/{quote(org_id, safe='')}/data"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiSoftwareInventoryResponse)


async def endpoint_software(
    transport: JsonObjectReader,
    *,
    org_id: str,
    endpoint_id: str,
    query: ApiEndpointSoftwareQuery | None = None,
) -> ApiEndpointSoftwareResponse:
    payload = await transport.get_json_object(
        (f"/installed-software/{quote(org_id, safe='')}/data/{quote(endpoint_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiEndpointSoftwareResponse)


async def missing_updates(
    transport: JsonObjectReader, *, org_id: str, query: ApiMissingUpdatesQuery | None = None
) -> ApiMissingUpdatesResponse:
    payload = await transport.get_json_object(
        (f"/updates/{quote(org_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiMissingUpdatesResponse)


async def update_endpoints(
    transport: JsonObjectReader,
    *,
    org_id: str,
    package_id: str,
    version_id: str,
    query: ApiUpdateEndpointsQuery | None = None,
) -> ApiUpdateEndpointsResponse:
    payload = await transport.get_json_object(
        (
            f"/updates"
            f"/{quote(org_id, safe='')}"
            f"/{quote(package_id, safe='')}"
            f"/versions"
            f"/{quote(version_id, safe='')}"
            f"/endpoints"
        ),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiUpdateEndpointsResponse)


async def repository_package(
    transport: JsonObjectReader,
    *,
    org_id: str,
    package_id: str,
    query: ApiRepositoryPackageQuery | None = None,
) -> ApiRepositoryPackage:
    payload = await transport.get_json_object(
        (f"/software-repository/{quote(org_id, safe='')}/{quote(package_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiRepositoryPackage)


_repository_version_adapter = TypeAdapter[ApiRepositoryVersionResponse](
    ApiRepositoryVersionResponse
)


async def repository_version(
    transport: JsonObjectReader, *, org_id: str, package_id: str, version_id: str
) -> ApiRepositoryVersionResponse:
    payload = await transport.get_json_object(
        f"/software-repository"
        f"/{quote(org_id, safe='')}"
        f"/{quote(package_id, safe='')}"
        f"/versions"
        f"/{quote(version_id, safe='')}"
    )
    return validate_response(payload, _repository_version_adapter)


async def vulnerabilities(
    transport: JsonObjectReader, *, org_id: str, query: ApiVulnerabilitiesQuery | None = None
) -> ApiVulnerabilitiesResponse:
    payload = await transport.get_json_object(
        (f"/vulnerabilities/{quote(org_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiVulnerabilitiesResponse)


async def vulnerability(
    transport: JsonObjectReader, *, org_id: str, cve_id: str
) -> ApiVulnerabilityDetail:
    payload = await transport.get_json_object(
        f"/vulnerabilities/{quote(org_id, safe='')}/{quote(cve_id, safe='')}"
    )
    return validate_response(payload, ApiVulnerabilityDetail)


async def vulnerability_endpoints(
    transport: JsonObjectReader,
    *,
    org_id: str,
    cve_id: str,
    query: ApiVulnerabilityEndpointsQuery | None = None,
) -> ApiVulnerabilityEndpointsResponse:
    payload = await transport.get_json_object(
        (f"/vulnerabilities/{quote(org_id, safe='')}/{quote(cve_id, safe='')}/endpoints"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiVulnerabilityEndpointsResponse)


async def remediations(
    transport: JsonObjectReader,
    *,
    org_id: str,
    cve_id: str,
    query: ApiRemediationsQuery | None = None,
) -> ApiRemediationsResponse:
    payload = await transport.get_json_object(
        (f"/vulnerabilities/{quote(org_id, safe='')}/{quote(cve_id, safe='')}/remediations"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiRemediationsResponse)


async def reports(
    transport: JsonObjectReader, *, query: ApiReportsQuery | None = None
) -> ApiReportsResponse:
    payload = await transport.get_json_object(
        "/reports/all",
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiReportsResponse)


async def report_data(
    transport: JsonObjectReader,
    *,
    org_id: str,
    report_id: str,
    query: ApiReportDataQuery | None = None,
) -> ApiReportDataResponse:
    payload = await transport.get_json_object(
        (f"/reportdata/{quote(org_id, safe='')}/{quote(report_id, safe='')}/data"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiReportDataResponse)


async def report_errors(
    transport: JsonObjectReader,
    *,
    org_id: str,
    report_id: str,
    query: ApiReportErrorsQuery | None = None,
) -> ApiReportErrorsResponse:
    payload = await transport.get_json_object(
        (f"/reportdata/{quote(org_id, safe='')}/{quote(report_id, safe='')}/errors"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiReportErrorsResponse)


async def report_drilldown(
    transport: JsonObjectReader,
    *,
    org_id: str,
    report_id: str,
    report_row_id: str,
    query: ApiReportDrilldownQuery | None = None,
) -> ApiReportDrilldownResponse:
    payload = await transport.get_json_object(
        (
            f"/reportdata"
            f"/{quote(org_id, safe='')}"
            f"/{quote(report_id, safe='')}"
            f"/data"
            f"/{quote(report_row_id, safe='')}"
            f"/drilldown"
        ),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiReportDrilldownResponse)


async def schedules(
    transport: JsonObjectReader, *, org_id: str, query: ApiSchedulesQuery | None = None
) -> ApiSchedulesResponse:
    payload = await transport.get_json_object(
        (f"/automations/schedules/{quote(org_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiSchedulesResponse)


async def instances(
    transport: JsonObjectReader, *, org_id: str, query: ApiInstancesQuery | None = None
) -> ApiInstancesResponse:
    payload = await transport.get_json_object(
        (f"/automations/instances/{quote(org_id, safe='')}"),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiInstancesResponse)


async def schedule(transport: JsonObjectReader, *, org_id: str, automation_id: str) -> ApiSchedule:
    payload = await transport.get_json_object(
        f"/automations/schedules/{quote(org_id, safe='')}/{quote(automation_id, safe='')}"
    )
    return validate_response(payload, ApiSchedule)


async def instance(transport: JsonObjectReader, *, org_id: str, automation_id: str) -> ApiInstance:
    payload = await transport.get_json_object(
        f"/automations/instances/{quote(org_id, safe='')}/{quote(automation_id, safe='')}"
    )
    return validate_response(payload, ApiInstance)


async def endpoint_results(
    transport: JsonObjectReader,
    *,
    org_id: str,
    instance_id: str,
    query: ApiEndpointResultsQuery | None = None,
) -> ApiEndpointResultsResponse:
    payload = await transport.get_json_object(
        (
            f"/automations"
            f"/instances"
            f"/{quote(org_id, safe='')}"
            f"/{quote(instance_id, safe='')}"
            f"/endpoint-results"
        ),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiEndpointResultsResponse)


async def endpoint_steps(
    transport: JsonObjectReader,
    *,
    org_id: str,
    instance_id: str,
    endpoint_id: str,
    query: ApiEndpointStepsQuery | None = None,
) -> ApiEndpointStepsResponse:
    payload = await transport.get_json_object(
        (
            f"/automations"
            f"/instances"
            f"/{quote(org_id, safe='')}"
            f"/{quote(instance_id, safe='')}"
            f"/endpoint-results"
            f"/{quote(endpoint_id, safe='')}"
            f"/details"
        ),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiEndpointStepsResponse)


async def deployment_statuses(
    transport: JsonObjectReader,
    *,
    org_id: str,
    automation_id: str,
    query: ApiDeploymentStatusesQuery | None = None,
) -> ApiDeploymentStatusesResponse:
    payload = await transport.get_json_object(
        (
            f"/automations"
            f"/schedules"
            f"/{quote(org_id, safe='')}"
            f"/{quote(automation_id, safe='')}"
            f"/deployment-statuses"
        ),
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiDeploymentStatusesResponse)


async def audit_events(
    transport: JsonObjectReader, *, query: ApiAuditEventsQuery | None = None
) -> ApiAuditEventsResponse:
    payload = await transport.get_json_object(
        "/audit/events",
        query=query.model_dump(by_alias=True, exclude_none=True) if query is not None else None,
    )
    return validate_response(payload, ApiAuditEventsResponse)


async def group(transport: JsonObjectReader, *, org_id: str, group_id: str) -> ApiEndpointGroup:
    payload = await transport.get_json_object(
        f"/endpoints/groups/{quote(org_id, safe='')}/{quote(group_id, safe='')}"
    )
    return validate_response(payload, ApiEndpointGroup)
