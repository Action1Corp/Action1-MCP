"""Generated Action1 API models. Do not edit."""

from typing import Annotated, Literal

from pydantic import (
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    StringConstraints,
)

from action1_mcp.action1_api.contracts import WireModel

type EndpointsCount = Annotated[StrictInt, Field(ge=0)]


type EndpointsCount1 = Annotated[StrictStr, Field(pattern="^[0-9]+$")]


type ApiApprovalStatus = Literal["New", "Approved", "Declined"]


class ApiAuditEventsQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    event: StrictStr | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    from_id: StrictStr | None = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    sortby: StrictStr | None = None
    timefrom: StrictStr | None = None
    timeto: StrictStr | None = None


type ApiAutoUninstallPackage = dict[
    Annotated[str, StringConstraints(pattern=r"^name:(.*)\.(exe|msi|msix)$", strict=True)],
    StrictStr,
]


type ExcludedUpdate = dict[
    Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)], StrictStr
]


type Values = Annotated[
    list[Literal["Windows - Optional", "Windows - Mandatory", "Applications"]],
    Field(min_length=1),
]


type Package = ExcludedUpdate


class RebootOptions(WireModel):
    auto_reboot: Literal["no", "yes"] | None = None
    message_text: StrictStr | None = None
    show_message: Literal["yes", "no"] | None = None
    timeout: StrictInt | StrictFloat | None = None


class Params2(WireModel):
    display_summary: StrictStr | None = None
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ]
        | None,
        Field(min_length=1),
    ] = None
    reboot_options: RebootOptions | None = None


class Params8(WireModel):
    display_summary: StrictStr | None = None
    reboot_options: RebootOptions | None = None


class PreviousRingOptions(WireModel):
    first_deployed_minutes_ago: StrictInt | StrictFloat | None = None
    ring_id: StrictStr | None = None
    success_rate_at_least: StrictInt | StrictFloat | None = None


class ApiAvailableRemediation(WireModel):
    package_id: StrictStr
    version: StrictStr | None = None
    version_id: StrictStr


class ApiCurrentUser(WireModel):
    email: StrictStr | None = None
    email_verified: Literal["yes", "no"] | None = None
    enabled: Literal["yes", "no"] | None = None
    first_name: StrictStr | None = None
    id: StrictStr
    identity_provider: StrictStr | None = None
    impersonating: Literal["no", "yes"] | None = None
    last_name: StrictStr | None = None
    mfa: Literal["yes", "no"] | None = None
    phone: StrictStr | None = None
    roles: StrictStr | None = None
    self: StrictStr | None = None
    session_timeout: StrictInt | StrictFloat | None = None
    system_role: Literal["User", "Admin", "Contributor"] | None = None
    timezone: StrictStr | None = None
    type: StrictStr | None = None
    user_type: Literal["API", "Interactive"] | None = None


class ApiCveOrigin(WireModel):
    source: Literal["NVD", "NVD++", "MSRC", "Office", "Apple Updates", "Ubuntu", "Debian"]


class ApiCveOriginExtended(WireModel):
    source: Literal["NVD", "NVD++", "MSRC", "Office", "Apple Updates", "Ubuntu", "Debian"]
    url: StrictStr | None = None


class RebootOptions5(WireModel):
    auto_reboot: Literal["no"] | None = None


class RebootOptions6(WireModel):
    auto_reboot: Literal["yes"] | None = None
    message_text: StrictStr | None = None
    show_message: Literal["yes", "no"] | None = None
    timeout: StrictInt | StrictFloat | None = None


class ApiDeployUpdateAll(WireModel):
    automatic_approve_updates: Literal["yes", "no"] = "no"
    automatic_install_delay_days: StrictInt | StrictFloat | None = None
    display_summary: StrictStr
    excluded_updates: list[ExcludedUpdate] | None = None
    reboot_options: RebootOptions5 | RebootOptions6
    require_update_approval: Literal["yes", "no"] = "yes"
    scope: Literal["All"]


class Filters(WireModel):
    name: Literal["update_sources"]
    operator: Literal["include", "exclude"]
    values: Annotated[
        list[Literal["Windows - Optional", "Windows - Mandatory", "Applications"]],
        Field(min_length=1),
    ]


class Filters3(WireModel):
    name: Literal["update_names", "update_vendors"]
    operator: Literal["include", "exclude"]
    values: list[StrictStr]


class RebootOptions7(RebootOptions5):
    pass


class RebootOptions8(RebootOptions6):
    pass


class RebootOptions9(RebootOptions5):
    pass


class RebootOptions10(RebootOptions6):
    pass


class ApiDeployUpdateSpecified(WireModel):
    display_summary: StrictStr
    excluded_updates: list[ExcludedUpdate] | None = None
    packages: list[Package]
    reboot_options: RebootOptions9 | RebootOptions10
    scope: Literal["Specified"]


class ApiDeploymentStatus(WireModel):
    deployment_count: StrictInt | None = None
    excluded: Literal["Yes", "No"] | None = None
    failure_count: StrictInt | None = None
    first_deployed_datetime: StrictStr | None = None
    id: StrictStr
    name: StrictStr
    self: StrictStr | None = None
    success_rate: StrictInt | StrictFloat | None = None
    type: StrictStr | None = None
    vendor: StrictStr | None = None
    version: StrictStr | None = None


class ApiDeploymentStatusesQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None


class ApiDeploymentStatusesResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiDeploymentStatus]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class MissingUpdates(WireModel):
    critical: StrictInt | StrictFloat | None = None
    other: StrictInt | StrictFloat | None = None


class Vulnerabilities(MissingUpdates):
    pass


class ApiEndpointCustomAttribute(WireModel):
    model_config = ConfigDict(
        regex_engine="python-re",
    )
    name: Annotated[
        StrictStr | None,
        Field(pattern="^(?!(name|comment)$)(?![\\\\\" '])(.+){1,50}$(?<![\\\\\" '])"),
    ] = None
    value: StrictStr | None = None


class UptimeAlerts(WireModel):
    offline_alerts_delay: StrictInt | StrictFloat | None = None
    offline_alerts_enabled: Literal["yes", "no"] | None = None
    online_alerts_enabled: Literal["yes", "no"] | None = None
    user_ids_for_notification: list[StrictStr] | None = None


class ApiEndpointMissingUpdatesQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    approval_status: Literal["New", "Approved", "Declined", "-Declined"] | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    security_severity: (
        Literal[
            "-Critical",
            "Critical",
            "Important",
            "Moderate",
            "Low",
            "Unspecified",
            "Other",
        ]
        | None
    ) = None
    sortby: StrictStr | None = None


class ApiEndpointResult(WireModel):
    action_name: StrictStr | None = None
    description: StrictStr | None = None
    details: StrictStr | None = None
    endpoint_name: StrictStr
    id: StrictStr
    percent_completed: StrictStr | None = None
    self: StrictStr | None = None
    status: Literal["Pending", "Stopped", "Running", "Success", "Warning", "Error"] | None = None
    time: StrictStr | None = None
    type: StrictStr | None = None


class ApiEndpointResultsQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    last_status: StrictStr | None = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    sortby: StrictStr | None = None


class ApiEndpointResultsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiEndpointResult]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class ApiEndpointSoftwareQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    sortby: StrictStr | None = None


type ApiEndpointStatusAttribute = Literal["Connected", "Disconnected", "Pending Uninstall"]


class ApiEndpointStep(WireModel):
    action_id: StrictStr | None = None
    action_name: StrictStr | None = None
    description: StrictStr | None = None
    id: StrictStr
    self: StrictStr | None = None
    status: Literal["Pending", "Stopped", "Running", "Success", "Warning", "Error"] | None = None
    time: StrictStr | None = None
    type: Literal["AutomationInstance_EndpointDetail"] | None = None


class ApiEndpointStepsQuery(ApiDeploymentStatusesQuery):
    pass


class ApiEndpointStepsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiEndpointStep]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class ApiEnterpriseApproval(WireModel):
    status: ApiApprovalStatus | None = None
    type: Literal["Enterprise"] | None = None


class ApiEnterprisePackageScope(WireModel):
    type: Literal["Enterprise"] | None = None


class ApiFileNameCloud(WireModel):
    name: StrictStr | None = None
    type: Literal["cloud"] | None = None


class ApiFileNameUnc(WireModel):
    name: StrictStr | None = None
    type: Literal["unc"] | None = None


class ApiGroupFilterCustomAttribute(WireModel):
    field_name: StrictStr | None = None
    field_value: StrictStr | None = None
    mode: Literal["include", "exclude"] | None = None


class ApiGroupFilterExactMatch(WireModel):
    field_name: Literal["OS", "reboot_required", "subscription_status", "status"] | None = None
    field_value: StrictStr | None = None
    mode: Literal["include", "exclude"] | None = None


class ApiGroupFilterExactMatchOrWildcard(WireModel):
    field_name: (
        Literal[
            "AD_organization_unit",
            "AD_security_groups",
            "agent_version",
            "CPU_name",
            "CPU_size",
            "comment",
            "name",
            "video",
            "MAC",
            "manufacturer",
            "platform",
            "serial",
            "user",
            "WiFi",
            "NIC",
        ]
        | None
    ) = None
    field_value: StrictStr | None = None
    mode: Literal["include", "exclude"] | None = None


class ApiGroupFilterMemberOf(WireModel):
    field_name: Literal["member_of"] | None = None
    field_value: StrictStr | None = None
    mode: Literal["include", "exclude"] | None = None


class ApiGroupFilterMemory(WireModel):
    field_name: Literal["RAM", "Disk"] | None = None
    field_value: StrictStr | None = None
    mode: Literal["include", "exclude"] | None = None


class ApiGroupFilterTime(WireModel):
    field_name: Literal["agent_install_date", "last_seen", "last_boot_time"] | None = None
    field_value: StrictStr | None = None
    mode: Literal["include", "exclude"] | None = None


type ApiGroupFilters = (
    ApiGroupFilterExactMatchOrWildcard
    | ApiGroupFilterExactMatch
    | ApiGroupFilterCustomAttribute
    | ApiGroupFilterTime
    | ApiGroupFilterMemory
    | ApiGroupFilterMemberOf
)


class ApiGroupsQuery(ApiEndpointSoftwareQuery):
    pass


class Endpoint(WireModel):
    id: StrictStr
    type: StrictStr


class ApiInstancesQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    completed: Literal["yes", "no"] | None = None
    endpoint_id: StrictStr | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    sortby: StrictStr | None = None
    status: Literal["Pending", "Stopped", "Running", "Success", "Warning", "Error"] | None = None


class RebootOptions11(RebootOptions5):
    pass


class RebootOptions12(RebootOptions6):
    pass


class Params13(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions11 | RebootOptions12


class AdditionalActions1(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params13
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId(WireModel):
    Windows_32: StrictStr | None = None
    Windows_64: StrictStr | None = None
    Windows_ARM64: StrictStr | None = None


class FileName(WireModel):
    Windows_32: ApiFileNameUnc | ApiFileNameCloud | None = None
    Windows_64: ApiFileNameCloud | ApiFileNameUnc | None = None
    Windows_ARM64: ApiFileNameCloud | ApiFileNameUnc | None = None


class RebootOptions13(RebootOptions5):
    pass


class RebootOptions14(RebootOptions6):
    pass


class Params16(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions13 | RebootOptions14


class AdditionalActions5(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params16
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId1(WireModel):
    Mac_AppleSilicon: StrictStr | None = None
    Mac_IntelCPU: StrictStr | None = None


class FileName1(WireModel):
    Mac_AppleSilicon: ApiFileNameCloud | None = None
    Mac_IntelCPU: ApiFileNameCloud | None = None


class RebootOptions15(RebootOptions5):
    pass


class RebootOptions16(RebootOptions6):
    pass


class Params19(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions15 | RebootOptions16


class AdditionalActions9(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params19
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId2(BinaryId):
    pass


class FileName2(FileName):
    pass


class RebootOptions17(RebootOptions5):
    pass


class RebootOptions18(RebootOptions6):
    pass


class Params22(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions17 | RebootOptions18


class AdditionalActions13(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params22
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId3(BinaryId1):
    pass


class FileName3(FileName1):
    pass


class RebootOptions19(RebootOptions5):
    pass


class RebootOptions20(RebootOptions6):
    pass


class Params25(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions19 | RebootOptions20


class AdditionalActions17(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params25
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId4(BinaryId):
    pass


class FileName4(FileName):
    pass


class RebootOptions21(RebootOptions5):
    pass


class RebootOptions22(RebootOptions6):
    pass


class Params28(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions21 | RebootOptions22


class AdditionalActions21(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params28
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId5(BinaryId1):
    pass


class FileName5(FileName1):
    pass


class ApiMissingUpdatesQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    approval_status: Literal["New", "Approved", "Declined", "-Declined"] | None = None
    builtin: Literal["Yes", "No"] | None = None
    custom: Literal["Yes", "No"] | None = None
    fields: StrictStr | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    only_latest: Literal["yes", "no"] | None = None
    security_severity: (
        Literal[
            "-Critical",
            "Critical",
            "Important",
            "Moderate",
            "Low",
            "Unspecified",
            "Other",
        ]
        | None
    ) = None
    sortby: StrictStr | None = None
    update_sla_end_day: StrictStr | None = None
    update_sla_start_day: StrictStr | None = None


type ApiOSMac = Literal["macOS Sequoia", "macOS Sonoma", "macOS Ventura", "macOS Monterey", "macOS"]


type ApiOSWindows = Literal[
    "Windows 11 (26H2)",
    "Windows 11 (26H1)",
    "Windows 11 (25H2)",
    "Windows 11 (24H2)",
    "Windows 11 (23H2)",
    "Windows 11 (22H2)",
    "Windows 11 (21H2)",
    "Windows 11",
    "Windows 10 (22H2)",
    "Windows 10 (21H2)",
    "Windows 10 (21H1)",
    "Windows 10 (20H2)",
    "Windows 10 (2004)",
    "Windows 10 (1909)",
    "Windows 10 (1903)",
    "Windows 10 (1809)",
    "Windows 10 (1803)",
    "Windows 10 (1709)",
    "Windows 10 (1703)",
    "Windows 10 (1607)",
    "Windows 10 (1511)",
    "Windows 10 (1507)",
    "Windows 10",
    "Windows 8.1",
    "Windows 8",
    "Windows 7",
    "Windows Vista",
    "Windows XP",
    "Windows Server 2025",
    "Windows Server 2022",
    "Windows Server 2019",
    "Windows Server 2016",
    "Windows Server 2012 R2",
    "Windows Server 2012",
    "Windows Server 2008 R2",
    "Windows Server 2008",
    "Windows Server 2003",
    "Windows Server",
]


type ApiOnlineStatus = Literal["SUCCESS", "WARNING", "ERROR"]


class ApiOrganization(WireModel):
    description: StrictStr | None = None
    id: StrictStr
    name: StrictStr
    self: StrictStr | None = None
    type: StrictStr | None = None


class ApiOrganizationApproval(WireModel):
    organization_id: StrictStr | None = None
    status: ApiApprovalStatus | None = None
    type: Literal["Organization"] | None = None


class ApiOrganizationPackageScope(WireModel):
    organization_id: StrictStr | None = None
    type: Literal["Organization"] | None = None


class ApiOrganizationsQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    admin: Literal["Yes", "No"] | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None


class ApiOrganizationsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiOrganization]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


type ApiPlatform = Literal["Windows", "Mac", "Linux"]


type ApiRebootRequired = Literal["Yes", "No"]


class ApiRemediationActor(WireModel):
    display_name: StrictStr | None = None
    email: StrictStr | None = None
    id: StrictStr | None = None


class ApiRemediationsQuery(ApiEndpointSoftwareQuery):
    pass


class DataSource(WireModel):
    id: StrictStr | None = None
    self: StrictStr | None = None


class Filter2(WireModel):
    data_source_id: StrictStr | None = None
    name: StrictStr | None = None
    operator: Literal["=", "<", ">", "<=", ">=", "<>"] | None = None
    value: StrictStr | None = None


class FilterSet(WireModel):
    filter_logic: StrictStr | None = None
    filters: list[Filter2] | None = None


class ApiReportCategory(WireModel):
    children: StrictStr | None = None
    description: StrictStr | None = None
    id: StrictStr
    large_image: Annotated[StrictStr | None, Field(deprecated=True)] = None
    long_description: StrictStr | None = None
    name: StrictStr
    parent_category: StrictStr | None = None
    self: StrictStr | None = None
    small_image: Annotated[StrictStr | None, Field(deprecated=True)] = None
    type: Literal["ReportCategory"] | None = None


class ApiReportColumns(WireModel):
    data_source_id: StrictStr | StrictInt | None = None
    enabled: Literal["yes", "no"] | None = None
    name: StrictStr | None = None
    sort: Literal["ASC", "DESC", "none"] | None = None


class ApiReportColumnsAliases(WireModel):
    data_source_id: StrictStr | StrictInt | None = None
    new_name: StrictStr | None = None
    original_name: StrictStr | None = None


class ApiReportDataQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    details: Literal["yes", "no"] | None = None
    endpoint_id: StrictStr | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    live_only: Literal["yes", "no"] | None = None
    sortby: StrictStr | None = None


class ApiReportDrilldownQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    live_only: Literal["yes", "no"] | None = None
    sortby: StrictStr | None = None


class ApiReportError(WireModel):
    description: StrictStr | None = None
    endpoint_id: StrictStr | None = None
    endpoint_name: StrictStr | None = None
    id: StrictStr
    self: StrictStr | None = None
    timestamp: StrictStr | None = None
    type: StrictStr | None = None


class ApiReportErrorsQuery(ApiEndpointSoftwareQuery):
    pass


class ApiReportErrorsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiReportError]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class ApiReportsQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    subtree: Literal["Yes", "No"] | None = None


class RebootOptions23(RebootOptions5):
    pass


class RebootOptions24(RebootOptions6):
    pass


class Params31(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions23 | RebootOptions24


class AdditionalActions25(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params31
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId6(BinaryId):
    pass


class FileName6(FileName):
    pass


class RebootOptions25(RebootOptions5):
    pass


class RebootOptions26(RebootOptions6):
    pass


class Params34(WireModel):
    display_summary: StrictStr
    packages: Annotated[
        list[
            dict[
                Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)],
                StrictStr,
            ]
        ],
        Field(min_length=1),
    ]
    reboot_options: RebootOptions25 | RebootOptions26


class AdditionalActions29(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params34
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_package"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class BinaryId7(BinaryId1):
    pass


class FileName7(FileName1):
    pass


class ApiRepositoryPackageQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    fields: StrictStr | None = None


type ApiResetCache = ApiRebootRequired


class ApiSchedulesQuery(ApiEndpointSoftwareQuery):
    pass


type ApiScopedApprovals = list[ApiEnterpriseApproval | ApiOrganizationApproval]


class ApiScriptParam(WireModel):
    default: StrictStr | None = None
    name: StrictStr | None = None
    type: Literal["String", "Int", "Float", "DateTimeString"] | None = None


type ApiScriptParams = list[ApiScriptParam]


class ApiSearchQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    query: StrictStr


type ApiSecuritySeverity = Literal["Critical", "Important", "Moderate", "Low", "Unspecified"]


class FieldInstallLocation(WireModel):
    install_date: StrictStr | None = None
    install_location: StrictStr | None = None
    installed_for: StrictStr | None = None


class ApiSoftwareInventoryQuery(ApiReportDrilldownQuery):
    pass


type ApiSoftwareRepositoryPackageInstallType = Literal["exe", "msi", "msix"]


class ApiSoftwareUpdate(ApiAvailableRemediation):
    pass


class ApiTokenRequest(WireModel):
    client_id: StrictStr
    client_secret: StrictStr


class ApiTokenResponse(WireModel):
    access_token: StrictStr
    expires_in: StrictInt | StrictFloat
    refresh_token: StrictStr | None = None
    token_type: Literal["Bearer"] | None = None


type ApiUninstallPackageById = ExcludedUpdate


class ApiUpdateEndpoint(WireModel):
    id: StrictStr
    installed_version: StrictStr | None = None
    name: StrictStr
    self: StrictStr | None = None
    type: StrictStr | None = None


class ApiUpdateEndpointsQuery(ApiEndpointSoftwareQuery):
    pass


class ApiUpdateEndpointsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiUpdateEndpoint]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


type ApiUpdateStatus = ApiOnlineStatus


type ApiUpdateType = Literal[
    "Regular Updates",
    "Critical - Non-Security",
    "Definition Updates",
    "Feature Updates",
    "Security Updates",
    "Service Packs",
    "Tools",
    "Update Rollups",
    "Drivers",
    "Upgrades",
    "Unknown",
]


class ApiVulnerabilitiesQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    CVEIDs: StrictStr | None = None
    endpoint_id: StrictStr | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    published_date_end: StrictStr | None = None
    published_date_start: StrictStr | None = None
    remediation_required_end_day: StrictStr | None = None
    remediation_required_start_day: StrictStr | None = None
    remediation_status: (
        Literal[
            "Overdue",
            "Due_soon",
            "Overdue_due_soon",
            "Due_later",
            "Control_applied",
            "All_except_control_applied",
        ]
        | None
    ) = None
    reset_cache: ApiResetCache | None = None
    score: Literal["Critical", "High", "Medium", "Low"] | None = None
    sortby: StrictStr | None = None


type ApiVulnerabilityAvailableUpdates = list[ApiAvailableRemediation]


class ApiVulnerabilityDetail(WireModel):
    access_complexity: Literal["Low", "Medium", "High"] | None = None
    access_vector: Literal["Local", "Network"] | None = None
    attack_complexity: Literal["Low", "Medium", "High"] | None = None
    attack_requirements: Literal["None", "Present"] | None = None
    attack_vector: Literal["Local", "Network"] | None = None
    authentication: Literal["None", "Single", "Multiple"] | None = None
    automatable: Literal["Not Defined", "No", "Yes"] | None = None
    availability_impact: Literal["Partial", "None", "Complete", "Low", "High"] | None = None
    availability_requirement: Literal["Not Defined", "High", "Medium", "Low"] | None = None
    base_severity: Literal["Critical", "High", "Medium", "Low", "None"] | None = None
    cisa_kev: Literal["Yes", "No"] | None = None
    known_ransomware_use: Annotated[
        Literal["Yes", "No", "Unknown"] | None,
        Field(alias="cisa_known_ransomware_campaign_use"),
    ] = None
    confidentiality_impact: Literal["Complete", "Partial", "None", "Low", "High"] | None = None
    confidentiality_requirement: Literal["Not Defined", "High", "Medium", "Low"] | None = None
    cve_id: StrictStr
    cve_origin: list[ApiCveOriginExtended] | None = None
    cvss_score: StrictStr | None = None
    description: StrictStr | None = None
    exploit_maturity: (
        Literal["Not Defined", "Attacked", "Proof-of-Concept", "Unreported"] | None
    ) = None
    exploitability_score: StrictStr | None = None
    impact_score: StrictStr | None = None
    integrity_impact: Literal["None", "Partial", "Complete", "Low", "High"] | None = None
    integrity_requirement: Literal["Not Defined", "High", "Medium", "Low"] | None = None
    modified_attack_complexity: Literal["Not Defined", "Low", "High"] | None = None
    modified_attack_requirements: Literal["Not Defined", "None", "Present"] | None = None
    modified_attack_vector: (
        Literal["Not Defined", "Network", "Adjacent", "Local", "Physical"] | None
    ) = None
    modified_privileges_required: Literal["Not Defined", "None", "Low", "High"] | None = None
    modified_subsequent_system_availability: (
        Literal["Not Defined", "Safety", "High", "Low", "Negligible"] | None
    ) = None
    modified_subsequent_system_confidentiality: (
        Literal["Not Defined", "High", "Low", "Negligible"] | None
    ) = None
    modified_subsequent_system_integrity: (
        Literal["Not Defined", "Safety", "High", "Low", "Negligible"] | None
    ) = None
    modified_user_interaction: Literal["Not Defined", "None", "Passive", "Active"] | None = None
    modified_vulnerable_system_availability: (
        Literal["Not Defined", "High", "Low", "None"] | None
    ) = None
    modified_vulnerable_system_confidentiality: (
        Literal["Not Defined", "High", "Low", "None"] | None
    ) = None
    modified_vulnerable_system_integrity: Literal["Not Defined", "High", "Low", "None"] | None = (
        None
    )
    privileges_required: Literal["None", "Low", "Medium", "High"] | None = None
    provider_urgency: Literal["Not Defined", "Red", "Amber", "Green", "Clear"] | None = None
    published_date: StrictStr | None = None
    recovery: Literal["Not Defined", "Automatic", "User", "Irrecoverable"] | None = None
    safety: Literal["Not Defined", "Present", "Negligible"] | None = None
    scope: Literal["Changed", "Unchanged"] | None = None
    subsequent_system_availability_impact: Literal["High", "Low", "None"] | None = None
    subsequent_system_confidentiality_impact: Literal["High", "Low", "None"] | None = None
    subsequent_system_integrity_impact: Literal["High", "Low", "None"] | None = None
    user_interaction: Literal["Required", "Not required", "None"] | None = None
    value_density: Literal["Not Defined", "Diffuse", "Concentrated"] | None = None
    vector_string: StrictStr | None = None
    version: StrictStr | None = None
    vulnerability_response_effort: Literal["Not Defined", "Low", "Moderate", "High"] | None = None
    vulnerable_system_availability_impact: Literal["High", "Low", "None"] | None = None
    vulnerable_system_confidentiality_impact: Literal["High", "Low", "None"] | None = None
    vulnerable_system_integrity_impact: Literal["High", "Low", "None"] | None = None


class ApiVulnerabilityEndpointsQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    product_names: StrictStr | None = None
    sortby: StrictStr | None = None


type ApiVulnerabilityStatus = ApiOnlineStatus


class ApiVulnerableVersion(WireModel):
    install_type: ApiSoftwareRepositoryPackageInstallType | list[StrictStr] | None = None
    uninstall_type: Literal["auto", "package"] | None = None
    version: StrictStr


type JsonValue = (
    StrictStr | StrictInt | StrictFloat | StrictBool | list[JsonValue] | dict[str, JsonValue] | None
)


class ApiAffectedSoftware(WireModel):
    available_updates: ApiVulnerabilityAvailableUpdates | None = None
    cve_origin: list[ApiCveOrigin] | None = None
    endpoints_count: EndpointsCount | EndpointsCount1 | None = None
    platform: ApiPlatform | None = None
    product_name: StrictStr
    versions: list[ApiVulnerableVersion] | None = None


class ApiAuditEvent(WireModel):
    description: StrictStr | None = None
    details: JsonValue | None = None
    event: StrictStr
    id: StrictStr
    object_name: StrictStr | None = None
    object_url: StrictStr | None = None
    org_id: StrictStr | None = None
    org_name: StrictStr | None = None
    self: StrictStr | None = None
    status_message: StrictStr | None = None
    timestamp: StrictStr
    type: StrictStr | None = None
    user_id: StrictStr | None = None
    user_name: StrictStr | None = None


class ApiAuditEventsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiAuditEvent]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


type Values1 = Annotated[list[ApiUpdateType], Field(min_length=1)]


type Values2 = Annotated[list[ApiSecuritySeverity], Field(min_length=1)]


class Filter(WireModel):
    name: (
        Literal[
            "update_sources",
            "update_types",
            "update_security_severities",
            "update_names",
            "update_vendors",
        ]
        | None
    ) = None
    operator: Literal["include", "exclude"] | None = None
    values: Values | Values1 | Values2 | list[StrictStr] | None = None


class Params(WireModel):
    automatic_approve_updates: Literal["yes", "no"] = "no"
    automatic_install_delay_days: StrictInt | StrictFloat | None = None
    display_summary: StrictStr | None = None
    excluded_updates: list[ExcludedUpdate] | None = None
    filters: list[Filter] | None = None
    packages: list[Package] | None = None
    reboot_options: RebootOptions | None = None
    require_update_approval: Literal["yes", "no"] = "yes"
    scope: Literal["MatchingFilters", "Specified", "All"] | None = None


type Params1 = Annotated[list[JsonValue], Field(max_length=0)]


class ApiAutomationAction1(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params | Params1
    template_id: Literal["deploy_update"]


class ApiAutomationAction2(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params2 | Params1
    template_id: Literal["deploy_package"]


class Params4(WireModel):
    display_summary: StrictStr | None = None
    packages: Annotated[
        list[ApiUninstallPackageById | ApiAutoUninstallPackage] | None,
        Field(min_length=1),
    ] = None
    reboot_options: RebootOptions | None = None


type Params5 = Params1


class ApiAutomationAction3(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params4 | Params5
    template_id: Literal["uninstall_program"]


class Params6(WireModel):
    condition_script_language: Literal["PowerShell", "Command", "Bash"] | None = None
    condition_script_text: StrictStr | None = None
    platform: Literal["Windows", "Mac", "Linux"] | None = None
    reboot_exit_codes: StrictStr | None = None
    run_script_id: StrictStr | None = None
    run_script_language: Literal["PowerShell", "Command", "Bash"] | None = None
    run_script_params: ApiScriptParams | None = None
    run_script_text: StrictStr | None = None


type Params7 = Params1


class ApiAutomationAction4(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params6 | Params7
    template_id: Literal["run_script"]


class ApiAutomationAction5(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params8 | Params7
    template_id: Literal["reboot"]


type Values4 = Values1


type Values5 = Values2


class Filter1(WireModel):
    name: (
        Literal[
            "update_sources",
            "update_types",
            "update_security_severities",
            "update_names",
            "update_vendors",
        ]
        | None
    ) = None
    operator: Literal["include", "exclude"] | None = None
    values: Values | Values4 | Values5 | list[StrictStr] | None = None


class Params10(WireModel):
    automatic_approve_updates: Literal["yes", "no"] = "no"
    automatic_install_delay_days: StrictInt | StrictFloat | None = None
    display_summary: StrictStr | None = None
    excluded_updates: list[ExcludedUpdate] | None = None
    filters: list[Filter1] | None = None
    packages: list[Package] | None = None
    previous_ring_options: PreviousRingOptions | None = None
    reboot_options: RebootOptions | None = None
    require_update_approval: Literal["yes", "no"] = "yes"
    scope: Literal["PreviousRing", "MatchingFilters", "Specified", "All"] | None = None


type Params11 = Params1


class ApiAutomationAction6(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params10 | Params11
    template_id: Literal["update_ring"]


class ApiAutomationAction7(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: dict[str, JsonValue] | Params11
    template_id: Literal["run_command", "run_powershell"]


type ApiAutomationAction = (
    ApiAutomationAction1
    | ApiAutomationAction2
    | ApiAutomationAction3
    | ApiAutomationAction4
    | ApiAutomationAction5
    | ApiAutomationAction6
    | ApiAutomationAction7
)


class Filters1(WireModel):
    name: Literal["update_types"]
    operator: Literal["include", "exclude"]
    values: Annotated[list[ApiUpdateType], Field(min_length=1)]


class Filters2(WireModel):
    name: Literal["update_security_severities"]
    operator: Literal["include", "exclude"]
    values: Annotated[list[ApiSecuritySeverity], Field(min_length=1)]


class ApiDeployUpdateMatchingFilters(WireModel):
    automatic_approve_updates: Literal["yes", "no"] = "no"
    automatic_install_delay_days: StrictInt | StrictFloat | None = None
    display_summary: StrictStr
    excluded_updates: list[ExcludedUpdate] | None = None
    filters: list[Filters | Filters1 | Filters2 | Filters3]
    reboot_options: RebootOptions7 | RebootOptions8
    require_update_approval: Literal["yes", "no"] = "yes"
    scope: Literal["MatchingFilters"]


class ApiEndpoint(WireModel):
    AD_organization_unit: StrictStr | None = None
    AD_security_groups: list[StrictStr] | None = None
    CPU_model: StrictStr | None = None
    CPU_name: StrictStr | None = None
    CPU_size: StrictStr | None = None
    MAC: StrictStr | None = None
    NIC: StrictStr | None = None
    operating_system: Annotated[StrictStr | None, Field(alias="OS")] = None
    RAM: StrictStr | None = None
    WiFi: StrictStr | None = None
    address: StrictStr | None = None
    agent_install_date: StrictStr | None = None
    agent_version: StrictStr | None = None
    architecture: (
        Literal[
            "x86",
            "x64",
            "Intel CPU",
            "Apple Silicon",
            "Intel/AMD x86 (32-bit, 80386+)",
            "Intel/AMD x86 (32-bit, 80486+)",
            "Intel/AMD x86 (32-bit, Pentium)",
            "Intel/AMD x86 (32-bit, Pentium Pro/II/III)",
            "Intel/AMD x86_64 (64-bit, AMD64/Intel 64)",
            "ARMv6 (32-bit, little-endian)",
            "ARMv7 (32-bit, little-endian)",
            "ARMv8 (64-bit, AArch64)",
            "PowerPC (32-bit)",
            "PowerPC (64-bit, big-endian)",
            "PowerPC (64-bit, little-endian)",
            "SPARC (32-bit)",
            "SPARC (64-bit)",
            "MIPS (32-bit, big-endian)",
            "MIPS (32-bit, little-endian)",
            "MIPS (64-bit, big-endian)",
            "MIPS (64-bit, little-endian)",
            "RISC-V (32-bit)",
            "RISC-V (64-bit)",
            "Intel Itanium (IA-64)",
            "IBM S/390 (32-bit)",
            "IBM zSeries/System z (64-bit)",
            "DEC Alpha",
            "HP PA-RISC",
            "SuperH (32-bit)",
            "SuperH (64-bit)",
            "LoongArch (64-bit)",
            "ARM",
            "ARM64",
            "Intel Itanium-based",
            "Unknown",
        ]
        | None
    ) = None
    comment: StrictStr | None = None
    custom: list[ApiEndpointCustomAttribute] | None = None
    device_name: StrictStr | None = None
    disk: StrictStr | None = None
    id: StrictStr
    last_boot_time: StrictStr | None = None
    last_seen: StrictStr | None = None
    manufacturer: StrictStr | None = None
    missing_updates: MissingUpdates | None = None
    name: StrictStr
    online_status: ApiOnlineStatus | None = None
    organization_id: StrictStr | None = None
    platform: Literal["Windows", "Mac", "Linux"] | None = None
    reboot_required: ApiRebootRequired | None = None
    self: StrictStr | None = None
    serial: StrictStr | None = None
    status: ApiEndpointStatusAttribute | None = None
    subscription_status: Literal["Active", "Inactive"] | None = None
    type: Literal["Endpoint"] | None = None
    update_status: ApiUpdateStatus | Literal["UNDEFINED"] | None = None
    user: StrictStr | None = None
    video: StrictStr | None = None
    vulnerabilities: Vulnerabilities | None = None
    vulnerability_status: ApiVulnerabilityStatus | Literal["UNDEFINED"] | None = None


class ApiEndpointGroup(WireModel):
    contents: StrictStr | None = None
    description: StrictStr | None = None
    exclude_filter: list[ApiGroupFilters] | None = None
    exclude_filter_logic: StrictStr | None = None
    id: StrictStr
    include_filter: list[ApiGroupFilters] | None = None
    include_filter_logic: StrictStr | None = None
    name: StrictStr
    self: StrictStr | None = None
    type: StrictStr | None = None
    uptime_alerts: UptimeAlerts | None = None


class ApiEndpointsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiEndpoint]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class ApiGroupMember(WireModel):
    AD_organization_unit: StrictStr | None = None
    AD_security_groups: list[StrictStr] | None = None
    CPU_model: StrictStr | None = None
    CPU_name: StrictStr | None = None
    CPU_size: StrictStr | None = None
    MAC: StrictStr | None = None
    NIC: StrictStr | None = None
    operating_system: Annotated[StrictStr | None, Field(alias="OS")] = None
    RAM: StrictStr | None = None
    WiFi: StrictStr | None = None
    added_via: Literal["criteria", "manual"] | None = None
    address: StrictStr | None = None
    agent_install_date: StrictStr | None = None
    agent_version: StrictStr | None = None
    architecture: (
        Literal[
            "x86",
            "x64",
            "Intel CPU",
            "Apple Silicon",
            "Intel/AMD x86 (32-bit, 80386+)",
            "Intel/AMD x86 (32-bit, 80486+)",
            "Intel/AMD x86 (32-bit, Pentium)",
            "Intel/AMD x86 (32-bit, Pentium Pro/II/III)",
            "Intel/AMD x86_64 (64-bit, AMD64/Intel 64)",
            "ARMv6 (32-bit, little-endian)",
            "ARMv7 (32-bit, little-endian)",
            "ARMv8 (64-bit, AArch64)",
            "PowerPC (32-bit)",
            "PowerPC (64-bit, big-endian)",
            "PowerPC (64-bit, little-endian)",
            "SPARC (32-bit)",
            "SPARC (64-bit)",
            "MIPS (32-bit, big-endian)",
            "MIPS (32-bit, little-endian)",
            "MIPS (64-bit, big-endian)",
            "MIPS (64-bit, little-endian)",
            "RISC-V (32-bit)",
            "RISC-V (64-bit)",
            "Intel Itanium (IA-64)",
            "IBM S/390 (32-bit)",
            "IBM zSeries/System z (64-bit)",
            "DEC Alpha",
            "HP PA-RISC",
            "SuperH (32-bit)",
            "SuperH (64-bit)",
            "LoongArch (64-bit)",
            "ARM",
            "ARM64",
            "Intel Itanium-based",
            "Unknown",
        ]
        | None
    ) = None
    comment: StrictStr | None = None
    custom: list[ApiEndpointCustomAttribute] | None = None
    device_name: StrictStr | None = None
    disk: StrictStr | None = None
    id: StrictStr
    last_boot_time: StrictStr | None = None
    last_seen: StrictStr | None = None
    manufacturer: StrictStr | None = None
    missing_updates: MissingUpdates | None = None
    name: StrictStr
    online_status: ApiOnlineStatus | None = None
    organization_id: StrictStr | None = None
    platform: Literal["Windows", "Mac", "Linux"] | None = None
    reboot_required: ApiRebootRequired | None = None
    self: StrictStr | None = None
    serial: StrictStr | None = None
    status: ApiEndpointStatusAttribute | None = None
    subscription_status: Literal["Active", "Inactive"] | None = None
    type: Literal["Endpoint"] | None = None
    update_status: ApiUpdateStatus | Literal["UNDEFINED"] | None = None
    user: StrictStr | None = None
    video: StrictStr | None = None
    vulnerabilities: Vulnerabilities | None = None
    vulnerability_status: ApiVulnerabilityStatus | Literal["UNDEFINED"] | None = None


class ApiGroupMembersResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiGroupMember]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class ApiGroupsResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiEndpointGroup]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class ApiInstance(WireModel):
    actions: list[ApiAutomationAction] | None = None
    end_time: StrictStr | None = None
    endpoint_results: StrictStr | None = None
    endpoints: list[Endpoint] | None = None
    id: StrictStr
    name: StrictStr
    percent_completed: StrictStr | None = None
    retry_minutes: StrictStr | None = None
    schedule: StrictStr | None = None
    self: StrictStr | None = None
    start_time: StrictStr | None = None
    status: Literal["Pending", "Stopped", "Running", "Success", "Warning", "Error"] | None = None
    type: StrictStr | None = None


class ApiInstancesResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiInstance]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class AdditionalActions(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: ApiDeployUpdateMatchingFilters | ApiDeployUpdateSpecified | ApiDeployUpdateAll
    priority: StrictStr | StrictInt
    template_id: Literal["deploy_update"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class Params14(WireModel):
    condition_script_language: Literal["PowerShell", "Command", "Bash"] | None = None
    condition_script_text: StrictStr | None = None
    platform: Literal["Windows", "Mac", "Linux"] | None = None
    reboot_exit_codes: StrictStr | None = None
    run_script_id: StrictStr
    run_script_params: ApiScriptParams


class Params15(WireModel):
    condition_script_language: Literal["PowerShell", "Command", "Bash"] | None = None
    condition_script_text: StrictStr | None = None
    platform: Literal["Windows", "Mac", "Linux"] | None = None
    reboot_exit_codes: StrictStr | None = None
    run_script_language: Literal["PowerShell", "Command", "Bash"]
    run_script_params: ApiScriptParams
    run_script_text: StrictStr


class AdditionalActions2(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params14 | Params15
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions3(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: dict[str, JsonValue]
    priority: StrictStr | StrictInt
    template_id: Literal["run_command", "run_powershell"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class Versions(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions | AdditionalActions1 | AdditionalActions2 | AdditionalActions3]
        | None
    ) = None
    allow_x86_x64_on_arm: Literal["no", "yes"] | None = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId | None = None
    file_name: FileName | None = None
    id: StrictStr
    install_type: Literal["msi", "exe", "msix"] | None = None
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    reboot_exit_codes: StrictStr | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    silent_uninstall_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    uninstall_app_name_match: StrictStr | None = None
    update_sla_deadline: StrictStr | None = None
    update_sla_status: (
        Literal[
            "Update Available",
            "Control applied",
            "Due later",
            "Due soon",
            "Overdue",
            "",
        ]
        | None
    ) = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None
    version_outdated: StrictStr | None = None


class AdditionalActions4(AdditionalActions):
    pass


class Params17(Params14):
    pass


class Params18(Params15):
    pass


class AdditionalActions6(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params17 | Params18
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions7(AdditionalActions3):
    pass


class Versions1(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions4 | AdditionalActions5 | AdditionalActions6 | AdditionalActions7]
        | None
    ) = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId1 | None = None
    file_name: FileName1 | None = None
    id: StrictStr
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    update_sla_deadline: StrictStr | None = None
    update_sla_status: (
        Literal[
            "Update Available",
            "Control applied",
            "Due later",
            "Due soon",
            "Overdue",
            "",
        ]
        | None
    ) = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None
    version_outdated: StrictStr | None = None


class ApiMissingUpdate(WireModel):
    builtin: Literal["yes", "no"] | None = None
    description: StrictStr | None = None
    id: StrictStr
    internal_notes: StrictStr | None = None
    kb_number: StrictStr | None = None
    name: StrictStr
    optional: Literal["Yes", "No", "Unknown"] | None = None
    organization_ids: list[StrictStr] | None = None
    reboot_needed: Literal["Possibly", "Unknown", "Never", "Always"] | None = None
    recommended: Literal["Yes", "No", "Unknown"] | None = None
    scope: ApiOrganizationPackageScope | ApiEnterprisePackageScope | None = None
    self: StrictStr | None = None
    size: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    type: Literal["SoftwareRepositoryPackage"] | None = None
    update_type: Literal["App", "Windows", "Mac", "Linux"] | None = None
    vendor: StrictStr | None = None
    versions: Annotated[list[Versions | Versions1], Field(max_length=1, min_length=1)]


class AdditionalActions8(AdditionalActions):
    pass


class Params20(Params14):
    pass


class Params21(Params15):
    pass


class AdditionalActions10(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params20 | Params21
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions11(AdditionalActions3):
    pass


class Versions2(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions8 | AdditionalActions9 | AdditionalActions10 | AdditionalActions11]
        | None
    ) = None
    allow_x86_x64_on_arm: Literal["no", "yes"] | None = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId2 | None = None
    file_name: FileName2 | None = None
    id: StrictStr
    install_type: Literal["msi", "exe", "msix"] | None = None
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    reboot_exit_codes: StrictStr | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    silent_uninstall_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    uninstall_app_name_match: StrictStr | None = None
    update_sla_deadline: StrictStr | None = None
    update_sla_status: (
        Literal[
            "Update Available",
            "Control applied",
            "Due later",
            "Due soon",
            "Overdue",
            "",
        ]
        | None
    ) = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None
    version_outdated: StrictStr | None = None


class AdditionalActions12(AdditionalActions):
    pass


class Params23(Params14):
    pass


class Params24(Params15):
    pass


class AdditionalActions14(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params23 | Params24
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions15(AdditionalActions3):
    pass


class Versions3(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions12 | AdditionalActions13 | AdditionalActions14 | AdditionalActions15]
        | None
    ) = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId3 | None = None
    file_name: FileName3 | None = None
    id: StrictStr
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    update_sla_deadline: StrictStr | None = None
    update_sla_status: (
        Literal[
            "Update Available",
            "Control applied",
            "Due later",
            "Due soon",
            "Overdue",
            "",
        ]
        | None
    ) = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None
    version_outdated: StrictStr | None = None


class ApiMissingUpdateMac(WireModel):
    builtin: Literal["yes", "no"] | None = None
    description: StrictStr | None = None
    id: StrictStr
    internal_notes: StrictStr | None = None
    kb_number: StrictStr | None = None
    name: StrictStr
    optional: Literal["Yes", "No", "Unknown"] | None = None
    organization_ids: list[StrictStr] | None = None
    reboot_needed: Literal["Possibly", "Unknown", "Never", "Always"] | None = None
    recommended: Literal["Yes", "No", "Unknown"] | None = None
    scope: ApiOrganizationPackageScope | ApiEnterprisePackageScope | None = None
    self: StrictStr | None = None
    size: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    type: Literal["SoftwareRepositoryPackage"] | None = None
    update_type: Literal["Mac"] | None = None
    vendor: StrictStr | None = None
    versions: Annotated[list[Versions2 | Versions3], Field(max_length=1, min_length=1)]


class AdditionalActions16(AdditionalActions):
    pass


class Params26(Params14):
    pass


class Params27(Params15):
    pass


class AdditionalActions18(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params26 | Params27
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions19(AdditionalActions3):
    pass


class Versions4(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions16 | AdditionalActions17 | AdditionalActions18 | AdditionalActions19]
        | None
    ) = None
    allow_x86_x64_on_arm: Literal["no", "yes"] | None = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId4 | None = None
    file_name: FileName4 | None = None
    id: StrictStr
    install_type: Literal["msi", "exe", "msix"] | None = None
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    reboot_exit_codes: StrictStr | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    silent_uninstall_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    uninstall_app_name_match: StrictStr | None = None
    update_sla_deadline: StrictStr | None = None
    update_sla_status: (
        Literal[
            "Update Available",
            "Control applied",
            "Due later",
            "Due soon",
            "Overdue",
            "",
        ]
        | None
    ) = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None
    version_outdated: StrictStr | None = None


class AdditionalActions20(AdditionalActions):
    pass


class Params29(Params14):
    pass


class Params30(Params15):
    pass


class AdditionalActions22(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params29 | Params30
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions23(AdditionalActions3):
    pass


class Versions5(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions20 | AdditionalActions21 | AdditionalActions22 | AdditionalActions23]
        | None
    ) = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId5 | None = None
    file_name: FileName5 | None = None
    id: StrictStr
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    update_sla_deadline: StrictStr | None = None
    update_sla_status: (
        Literal[
            "Update Available",
            "Control applied",
            "Due later",
            "Due soon",
            "Overdue",
            "",
        ]
        | None
    ) = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None
    version_outdated: StrictStr | None = None


class ApiMissingUpdateWindows(WireModel):
    builtin: Literal["yes", "no"] | None = None
    description: StrictStr | None = None
    id: StrictStr
    internal_notes: StrictStr | None = None
    kb_number: StrictStr | None = None
    name: StrictStr
    optional: Literal["Yes", "No", "Unknown"] | None = None
    organization_ids: list[StrictStr] | None = None
    reboot_needed: Literal["Possibly", "Unknown", "Never", "Always"] | None = None
    recommended: Literal["Yes", "No", "Unknown"] | None = None
    scope: ApiOrganizationPackageScope | ApiEnterprisePackageScope | None = None
    self: StrictStr | None = None
    size: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    type: Literal["SoftwareRepositoryPackage"] | None = None
    update_type: Literal["Windows"] | None = None
    vendor: StrictStr | None = None
    versions: Annotated[list[Versions4 | Versions5], Field(max_length=1, min_length=1)]


class ApiMissingUpdatesResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiMissingUpdate | ApiMissingUpdateWindows | ApiMissingUpdateMac]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


type ApiOS = ApiOSWindows | ApiOSMac | Literal["Windows", "Mac", "Linux"]


class ApiRemediation(WireModel):
    comment: StrictStr | None = None
    creation_date: StrictStr | None = None
    product_name: StrictStr
    remediated_by: ApiRemediationActor | None = None
    remediation_id: StrictStr


class ApiRemediationsResponse(WireModel):
    from_: Annotated[StrictStr | None, Field(alias="from")] = None
    items: list[ApiRemediation]
    limit: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None


class ApiReport(WireModel):
    alertable: Literal["yes", "no", "broken"] | None = None
    builtin: Literal["yes", "no"] | None = None
    column_aliases: list[ApiReportColumnsAliases] | None = None
    data_sources: list[DataSource] | None = None
    description: StrictStr | None = None
    drilldown_columns: list[ApiReportColumns] | None = None
    filter_set: FilterSet | None = None
    id: StrictStr
    long_description: StrictStr | None = None
    name: StrictStr
    parent_category: StrictStr | None = None
    report_data: StrictStr | None = None
    report_errors: StrictStr | None = None
    self: StrictStr | None = None
    simple: Literal["yes", "no"] | None = None
    simple_columns: list[ApiReportColumns] | None = None
    summary_columns: list[ApiReportColumns] | None = None
    summary_customizable: Literal["yes", "no"] | None = None
    type: Literal["Report"] | None = None


type ApiReportCatalogEntry = ApiReportCategory | ApiReport


class ApiReportDataDetails(WireModel):
    fields: dict[Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)], JsonValue]
    group_fields: list[StrictStr] | None = None
    id: StrictStr
    last_refresh: StrictStr | None = None
    response_type: Literal["live", "cache"] | None = None
    self: StrictStr | None = None
    type: StrictStr | None = None


class ApiReportDataSimple(WireModel):
    fields: dict[Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)], JsonValue]
    id: StrictStr
    last_refresh: StrictStr | None = None
    response_type: Literal["live", "cache"] | None = None
    self: StrictStr | None = None
    type: StrictStr | None = None


class ApiReportDataSummary(WireModel):
    drilldown: StrictStr | None = None
    drilldown_field: StrictStr | None = None
    fields: dict[Annotated[str, StringConstraints(pattern=r"^.*$", strict=True)], JsonValue]
    id: StrictStr
    last_refresh: StrictStr | None = None
    response_type: Literal["live", "cache"] | None = None
    self: StrictStr | None = None
    type: StrictStr | None = None


class ApiReportDrilldownResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiReportDataSimple]
    last_requery: StrictStr | None = None
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_errors: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    total_live_responses: StrictStr | None = None
    total_sent_requests: StrictStr | None = None
    type: Literal["ResultPage"] | None = None


class ApiReportsResponse(WireModel):
    items: list[ApiReportCatalogEntry]


class AdditionalActions24(AdditionalActions):
    pass


class Params32(Params14):
    pass


class Params33(Params15):
    pass


class AdditionalActions26(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params32 | Params33
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions27(AdditionalActions3):
    pass


class Versions6(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions24 | AdditionalActions25 | AdditionalActions26 | AdditionalActions27]
        | None
    ) = None
    allow_x86_x64_on_arm: Literal["no", "yes"] | None = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId6 | None = None
    file_name: FileName6 | None = None
    id: StrictStr
    install_type: Literal["msi", "exe", "msix"] | None = None
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    reboot_exit_codes: StrictStr | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    silent_uninstall_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    uninstall_app_name_match: StrictStr | None = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None


class AdditionalActions28(AdditionalActions):
    pass


class Params35(Params14):
    pass


class Params36(Params15):
    pass


class AdditionalActions30(WireModel):
    id: StrictStr | None = None
    name: StrictStr
    params: Params35 | Params36
    priority: StrictStr | StrictInt
    template_id: Literal["run_script"]
    when: Literal[
        "before_install",
        "after_install",
        "before_uninstall",
        "after_uninstall",
        "disable_updates",
    ]


class AdditionalActions31(AdditionalActions3):
    pass


class Versions7(WireModel):
    EULA_accepted: Literal["yes", "no"] | None = None
    EULA_text: StrictStr | None = None
    additional_actions: (
        list[AdditionalActions28 | AdditionalActions29 | AdditionalActions30 | AdditionalActions31]
        | None
    ) = None
    app_name_match: StrictStr | None = None
    approval_status: ApiApprovalStatus | Literal[""] | None = None
    apps_matched: list[StrictStr] | None = None
    binary_id: BinaryId7 | None = None
    file_name: FileName7 | None = None
    id: StrictStr
    minimum_agent_version: Annotated[
        StrictStr | None, Field(alias="minimum_required_agent_version")
    ] = None
    notes: StrictStr | None = None
    os: list[StrictStr] | None = None
    release_date: StrictStr | None = None
    scoped_approvals: ApiScopedApprovals | None = None
    security_cves: Annotated[StrictStr | None, Field(alias="security_CVE")] = None
    security_severity: Literal["Critical", "Important", "Moderate", "Low", "Unspecified"] | None = (
        None
    )
    self: StrictStr | None = None
    silent_install_switches: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    success_exit_codes: StrictStr | None = None
    type: StrictStr | None = None
    update_type: (
        Literal[
            "Regular Updates",
            "Critical - Non-Security",
            "Definition Updates",
            "Feature Updates",
            "Security Updates",
            "Service Packs",
            "Tools",
            "Update Rollups",
            "Drivers",
            "Upgrades",
            "Unknown",
        ]
        | None
    ) = None
    version: StrictStr | None = None


class ApiRepositoryPackage(WireModel):
    builtin: Literal["yes", "no"] | None = None
    description: StrictStr | None = None
    id: StrictStr
    internal_notes: StrictStr | None = None
    name: StrictStr
    scope: ApiOrganizationPackageScope | ApiEnterprisePackageScope | None = None
    self: StrictStr | None = None
    status: Literal["Published", "Draft"] | None = None
    type: Literal["SoftwareRepositoryPackage"] | None = None
    vendor: StrictStr | None = None
    versions: list[Versions6 | Versions7] | None = None


class ApiSchedule(WireModel):
    actions: list[ApiAutomationAction] | None = None
    endpoints: list[Endpoint] | None = None
    id: StrictStr
    last_instance: StrictStr | None = None
    last_run: StrictStr | None = None
    name: StrictStr
    next_run: StrictStr | None = None
    retry_minutes: StrictStr | None = None
    self: StrictStr | None = None
    settings: StrictStr | None = None
    settings_timezone: Literal["UTC", "LOCALTIME"] = "UTC"
    type: StrictStr | None = None


class ApiSchedulesResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiSchedule]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


type ApiSearchHit = ApiEndpoint | ApiReport | ApiRepositoryPackage


class ApiSearchResponse(WireModel):
    items: list[ApiSearchHit]


class Fields(WireModel):
    endpoint_count: Annotated[StrictStr | None, Field(alias="Endpoints")] = None
    install_date: Annotated[StrictStr | None, Field(alias="Install Date")] = None
    install_location: Annotated[StrictStr | None, Field(alias="Install Location")] = None
    install_type: Annotated[StrictStr | None, Field(alias="Install Type")] = None
    installed_for: Annotated[StrictStr | None, Field(alias="Installed For")] = None
    name: Annotated[StrictStr, Field(alias="Name")]
    platform: Annotated[StrictStr | None, Field(alias="Platform")] = None
    update_status: Annotated[
        Literal[
            "Update Available",
            "Current",
            "None",
            "Calculating...",
            "Up to Date",
            "Unmanaged",
            "Unknown",
            "Critical Update Available",
            "Important Update Available",
            "Moderate Update Available",
        ]
        | None,
        Field(alias="Update Status"),
    ] = None
    vendor: Annotated[StrictStr | None, Field(alias="Vendor")] = None
    version: Annotated[StrictStr | None, Field(alias="Version")] = None
    field_AutoUninstall: Annotated[
        Literal["yes", "no", ""] | None, Field(alias="_AutoUninstall")
    ] = None
    field_Install_Locations: Annotated[
        list[FieldInstallLocation] | None, Field(alias="_Install_Locations")
    ] = None
    missing_updates: Annotated[list[ApiSoftwareUpdate] | None, Field(alias="_Missing_Updates")] = (
        None
    )
    field_Organizations_Ids: Annotated[
        list[StrictStr] | None, Field(alias="_Organizations_Ids")
    ] = None
    field_Update_Status_sortby: Annotated[
        StrictStr | None, Field(alias="_Update Status_sortby")
    ] = None
    order_by: StrictStr | None = None


class ApiSoftwareEndpoint(WireModel):
    fields: Fields
    id: StrictStr
    last_refresh: StrictStr | None = None
    response_type: Literal["live", "cache"] | None = None
    self: StrictStr | None = None
    type: StrictStr | None = None


class Fields1(WireModel):
    endpoint_count: Annotated[StrictStr | None, Field(alias="Endpoints")] = None
    install_type: Annotated[StrictStr | None, Field(alias="Install Type")] = None
    name: Annotated[StrictStr, Field(alias="Name")]
    platform: Annotated[StrictStr | None, Field(alias="Platform")] = None
    update_status: Annotated[
        Literal[
            "Update Available",
            "Current",
            "None",
            "Calculating...",
            "Up to Date",
            "Unmanaged",
            "Unknown",
            "Critical Update Available",
            "Important Update Available",
            "Moderate Update Available",
        ]
        | None,
        Field(alias="Update Status"),
    ] = None
    vendor: Annotated[StrictStr | None, Field(alias="Vendor")] = None
    version: Annotated[StrictStr | None, Field(alias="Version")] = None
    field_AutoUninstall: Annotated[
        Literal["yes", "no", ""] | None, Field(alias="_AutoUninstall")
    ] = None
    missing_updates: Annotated[list[ApiSoftwareUpdate] | None, Field(alias="_Missing_Updates")] = (
        None
    )
    field_Organizations_Ids: Annotated[
        list[StrictStr] | None, Field(alias="_Organizations_Ids")
    ] = None
    field_Update_Status_sortby: Annotated[
        StrictStr | None, Field(alias="_Update Status_sortby")
    ] = None


class ApiSoftwareSummary(WireModel):
    drilldown: StrictStr | None = None
    drilldown_field: StrictStr | None = None
    fields: Fields1
    id: StrictStr
    last_refresh: StrictStr | None = None
    response_type: Literal["live", "cache"] | None = None
    self: StrictStr | None = None
    type: StrictStr | None = None


class ApiVulnerability(WireModel):
    cisa_kev: Literal["Yes", "No"] | None = None
    cve_id: StrictStr
    cvss_score: StrictStr | None = None
    endpoints_count: StrictInt | EndpointsCount1 | None = None
    organization_id: StrictStr | None = None
    organization_ids: list[StrictStr] | None = None
    published_date: StrictStr | None = None
    remediation_deadline: StrictStr | None = None
    remediation_status: (
        Literal["Overdue", "Due soon", "Due later", "Control applied", "N/A"] | None
    ) = None
    software: list[ApiAffectedSoftware] | None = None
    vector_string: StrictStr | None = None


type ApiVulnerabilitySoftware = list[ApiAffectedSoftware]


class ApiVulnerableEndpoint(WireModel):
    operating_system: Annotated[StrictStr | None, Field(alias="OS")] = None
    endpoint_id: StrictStr
    endpoint_name: StrictStr
    organization_id: StrictStr | None = None
    software: ApiVulnerabilitySoftware | None = None
    user: StrictStr | None = None


class ApiEndpointMissingUpdatesResponse(ApiMissingUpdatesResponse):
    pass


class ApiEndpointSoftwareResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiSoftwareEndpoint]
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    type: Literal["ResultPage"] | None = None


class ApiEndpointsQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    platform: Annotated[ApiOS | None, Field(alias="OS")] = None
    fields: Literal["*", "missing_updates", "vulnerabilities"] | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    online_status: ApiOnlineStatus | None = None
    reboot_required: ApiRebootRequired | None = None
    reset_cache: ApiResetCache | None = None
    sortby: StrictStr | None = None
    status: ApiEndpointStatusAttribute | None = None
    update_status: ApiUpdateStatus | None = None
    vulnerability_status: ApiVulnerabilityStatus | None = None


class ApiGroupMembersQuery(WireModel):
    model_config = ConfigDict(
        extra="forbid",
    )
    platform: Annotated[ApiOS | None, Field(alias="OS")] = None
    fields: Literal["*", "missing_updates", "vulnerabilities"] | None = None
    filter: StrictStr | None = None
    from_: Annotated[StrictInt | None, Field(alias="from")] = None
    limit: Annotated[StrictInt | StrictFloat | None, Field(ge=1.0)] = None
    online_status: ApiOnlineStatus | None = None
    reboot_required: ApiRebootRequired | None = None
    sortby: StrictStr | None = None
    status: ApiEndpointStatusAttribute | None = None
    update_status: ApiUpdateStatus | None = None
    vulnerability_status: ApiVulnerabilityStatus | None = None


class ApiReportDataResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiReportDataSummary | ApiReportDataSimple | ApiReportDataDetails]
    last_requery: StrictStr | None = None
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_errors: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    total_live_responses: StrictStr | None = None
    total_sent_requests: StrictStr | None = None
    type: Literal["ResultPage"] | None = None


class ApiSoftwareInventoryResponse(WireModel):
    id: StrictStr | None = None
    items: list[ApiSoftwareSummary]
    last_requery: StrictStr | None = None
    limit: StrictStr | None = None
    next_page: StrictStr | None = None
    prev_page: StrictStr | None = None
    self: StrictStr | None = None
    total_errors: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
    total_live_responses: StrictStr | None = None
    total_sent_requests: StrictStr | None = None
    type: Literal["ResultPage"] | None = None


class ApiVulnerabilitiesResponse(WireModel):
    from_: Annotated[StrictStr | None, Field(alias="from")] = None
    items: list[ApiVulnerability]
    limit: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None


class ApiVulnerabilityEndpointsResponse(WireModel):
    from_: Annotated[StrictStr | None, Field(alias="from")] = None
    items: list[ApiVulnerableEndpoint]
    limit: StrictStr | None = None
    total_items: Annotated[StrictStr | None, Field(pattern="^[0-9]+\\+?$")] = None
