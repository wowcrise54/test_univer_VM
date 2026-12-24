"""Compatibility imports for the resource-specific MP VM client."""
from __future__ import annotations

import time as time

from .mpvm.asset_queries import (
    build_asset_id_pdql_for_ips,
    build_asset_resolution_pdql,
    pdql_quote,
)
from .mpvm.asset_removal_api import (
    AssetRemovalApi,
)
from .mpvm.asset_tree_api import (
    AssetTreeApi,
)
from .mpvm.client_base import (
    AuthConfig,
    MpVmApiError,
    VulnerabilityGroupsNoContent,
    as_dict_list,
    build_default_token_url,
    compact_json_summary,
    dedupe_keep_order,
    ensure_items,
    ensure_list,
    format_limited_list,
    normalize_url,
    optional_int,
    status_strings,
    utc_now_iso_millis,
)
from .mpvm.endpoints import (
    ASSET_CARD_PDQL,
    ASSET_GRID_DATA_PATH,
    ASSET_GRID_EXPORT_PATH,
    ASSET_GRID_GROUP_DATA_PATH,
    ASSET_GRID_PATH,
    ASSET_GROUP_HIERARCHY_PATH,
    ASSET_GROUP_OPERATION_PATH,
    ASSET_GROUP_REMOVE_OPERATION_PATH,
    ASSET_GROUPS_PATH,
    ASSET_ID_PDQL,
    ASSET_METADATA_PATH,
    ASSET_OS_VULNERABILITIES_PATH,
    ASSET_REMOVE_OPERATION_PATH,
    ASSET_RESOLUTION_PDQL,
    ASSET_SOFTWARE_VULNERABILITIES_PATH,
    ASSET_TIMELINE_TOKEN_PATH,
    ASSET_TREE_COLLECTION_PATH,
    ASSET_TREE_NODE_PATH,
    ASSET_TREE_ROOT_PATH,
    ASSET_VULNERABILITIES_HEADER_PATH,
    ASSET_VULNERABILITY_COLLECTION_PATH,
    CONNECTION_CHECK_PAYLOAD,
    CREDENTIALS_PATH,
    DEFAULT_SCOPE,
    DOCKER_VULNERABILITY_PDQL,
    SCANNER_JOB_ERRORS_PATH,
    SCANNER_PROFILES_PATH,
    SCANNER_RUN_JOBS_PATH,
    SCANNER_TASK_CONNECTION_CHECK_START_PATH,
    SCANNER_TASK_RUNS_PATH,
    SCANNER_TASK_START_PATH,
    SCANNER_TASK_STOP_PATH,
    SCANNER_TASK_VALIDATION_PATH,
    SCANNER_TASKS_CREATE_PATH,
    SCANNER_TASKS_DELETE_V3_PATH,
    SCANNER_TASKS_LIST_V4_PATH,
    SCANNER_TASKS_UPDATE_PATH,
    SCOPES_PATH,
    SOFTWARE_VULN_PDQL,
    TRENDING_VULNERABILITY_PDQL,
    VULNER_PASSPORT_PDQL,
    VULNERABILITY_DETAIL_PATH,
)
from .mpvm.export_csv import (
    asset_id_from_csv_row as asset_id_from_csv_row,
)
from .mpvm.export_csv import (
    csv_dict_reader as csv_dict_reader,
)
from .mpvm.export_csv import (
    extract_asset_ids_from_csv as extract_asset_ids_from_csv,
)
from .mpvm.export_csv import (
    extract_ips_from_csv as extract_ips_from_csv,
)
from .mpvm.export_csv import (
    extract_uuid as extract_uuid,
)
from .mpvm.export_csv import (
    normalize_csv_key as normalize_csv_key,
)
from .mpvm.inventory_api import (
    InventoryApi,
)
from .mpvm.scanner_api import (
    ScannerApi,
)
from .mpvm.scanner_payload import (
    build_credential_overrides,
    build_disabled_daily_trigger,
    build_scanner_task_payload,
    build_windows_credential_overrides,
)
from .mpvm.task_status import (
    _IN_PROGRESS_STATUSES,
    _connection_check_rejection_counts,
    extract_successful_connection_targets,
    has_blocking_error_status,
    has_error_status,
    has_failed_status,
    has_success_status,
    is_finished,
    is_host_discovery_profile,
    is_scanner_task_not_found,
    is_scanner_task_not_found_response,
    is_successful_connection_check_job,
    is_successful_connection_check_result,
    parse_asset_removal_operation,
)

__all__ = [
    "ASSET_CARD_PDQL",
    "ASSET_GRID_DATA_PATH",
    "ASSET_GRID_EXPORT_PATH",
    "ASSET_GRID_GROUP_DATA_PATH",
    "ASSET_GRID_PATH",
    "ASSET_GROUPS_PATH",
    "ASSET_GROUP_HIERARCHY_PATH",
    "ASSET_GROUP_OPERATION_PATH",
    "ASSET_GROUP_REMOVE_OPERATION_PATH",
    "ASSET_ID_PDQL",
    "ASSET_METADATA_PATH",
    "ASSET_OS_VULNERABILITIES_PATH",
    "ASSET_REMOVE_OPERATION_PATH",
    "ASSET_RESOLUTION_PDQL",
    "ASSET_SOFTWARE_VULNERABILITIES_PATH",
    "ASSET_TIMELINE_TOKEN_PATH",
    "ASSET_TREE_COLLECTION_PATH",
    "ASSET_TREE_NODE_PATH",
    "ASSET_TREE_ROOT_PATH",
    "ASSET_VULNERABILITIES_HEADER_PATH",
    "ASSET_VULNERABILITY_COLLECTION_PATH",
    "AuthConfig",
    "CONNECTION_CHECK_PAYLOAD",
    "CREDENTIALS_PATH",
    "DEFAULT_SCOPE",
    "DOCKER_VULNERABILITY_PDQL",
    "MpVmApiError",
    "MpVmClient",
    "SCANNER_JOB_ERRORS_PATH",
    "SCANNER_PROFILES_PATH",
    "SCANNER_RUN_JOBS_PATH",
    "SCANNER_TASKS_CREATE_PATH",
    "SCANNER_TASKS_DELETE_V3_PATH",
    "SCANNER_TASKS_LIST_V4_PATH",
    "SCANNER_TASKS_UPDATE_PATH",
    "SCANNER_TASK_CONNECTION_CHECK_START_PATH",
    "SCANNER_TASK_RUNS_PATH",
    "SCANNER_TASK_START_PATH",
    "SCANNER_TASK_STOP_PATH",
    "SCANNER_TASK_VALIDATION_PATH",
    "SCOPES_PATH",
    "SOFTWARE_VULN_PDQL",
    "TRENDING_VULNERABILITY_PDQL",
    "VULNERABILITY_DETAIL_PATH",
    "VULNER_PASSPORT_PDQL",
    "VulnerabilityGroupsNoContent",
    "_IN_PROGRESS_STATUSES",
    "_connection_check_rejection_counts",
    "as_dict_list",
    "asset_id_from_csv_row",
    "build_asset_id_pdql_for_ips",
    "build_asset_resolution_pdql",
    "build_credential_overrides",
    "build_default_token_url",
    "build_disabled_daily_trigger",
    "build_scanner_task_payload",
    "build_windows_credential_overrides",
    "compact_json_summary",
    "csv_dict_reader",
    "dedupe_keep_order",
    "ensure_items",
    "ensure_list",
    "extract_asset_ids_from_csv",
    "extract_ips_from_csv",
    "extract_successful_connection_targets",
    "extract_uuid",
    "format_limited_list",
    "has_blocking_error_status",
    "has_error_status",
    "has_failed_status",
    "has_success_status",
    "is_finished",
    "is_host_discovery_profile",
    "is_scanner_task_not_found",
    "is_scanner_task_not_found_response",
    "is_successful_connection_check_job",
    "is_successful_connection_check_result",
    "normalize_csv_key",
    "normalize_url",
    "optional_int",
    "parse_asset_removal_operation",
    "pdql_quote",
    "status_strings",
    "utc_now_iso_millis",
]


class MpVmClient(InventoryApi, AssetTreeApi, ScannerApi, AssetRemovalApi):
    """All resource groups share one authenticated transport and request budget."""
