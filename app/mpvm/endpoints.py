from __future__ import annotations

import os

ASSET_GRID_PATH = "/api/assets_temporal_readmodel/v1/assets_grid"
ASSET_GRID_DATA_PATH = "/api/assets_temporal_readmodel/v1/assets_grid/data"
ASSET_GRID_GROUP_DATA_PATH = "/api/assets_temporal_readmodel/v1/assets_grid/group/data"
ASSET_GRID_EXPORT_PATH = "/api/assets_temporal_readmodel/v1/assets_grid/export"
ASSET_GROUPS_PATH = "/api/assets_processing/v2/groups"
ASSET_GROUP_OPERATION_PATH = "/api/assets_processing/v2/groups/operations/{operation_id}"
ASSET_GROUP_REMOVE_OPERATION_PATH = "/api/assets_processing/v2/groups/removeOperation"
ASSET_GROUP_HIERARCHY_PATH = "/api/assets_temporal_readmodel/v2/groups/hierarchy"
VULNERABILITY_DETAIL_PATH = "/api/assets_temporal_readmodel/v1/vulnerabilities/{passport_id}"
ASSET_TIMELINE_TOKEN_PATH = "/api/v1/asset/timeline/{asset_id}/token"
ASSET_TREE_ROOT_PATH = "/api/assets/tree/root"
ASSET_TREE_COLLECTION_PATH = "/api/assets/tree/collection/{asset_type}/{object_id}/{collection_name}"
ASSET_TREE_NODE_PATH = "/api/assets/tree/node/{asset_type}/{object_id}"
ASSET_METADATA_PATH = "/api/assets/metadata/{asset_type}"
ASSET_VULNERABILITIES_HEADER_PATH = "/api/widgets/assets/HostVulnerabilitiesHeader/{timeline_token}"
ASSET_OS_VULNERABILITIES_PATH = "/api/widgets/assets/HostOSVulnerabilities/{timeline_token}"
ASSET_SOFTWARE_VULNERABILITIES_PATH = "/api/widgets/assets/HostSoftVulnerabilities/{timeline_token}"
ASSET_VULNERABILITY_COLLECTION_PATH = "/api/widgets/assets/{collection_type}/{timeline_token}/collections/{collection_id}"
SCOPES_PATH = "/api/scopes/v2/scopes"
CREDENTIALS_PATH = "/api/v3/credentials"
ASSET_REMOVE_OPERATION_PATH = "/api/assets_processing/v1/asset_operations/removeAssets"
SCANNER_PROFILES_PATH = "/api/scanning/v3/scanner_profiles"
SCANNER_TASKS_CREATE_PATH = "/api/scanning/v4/scanner_tasks/create"
SCANNER_TASKS_UPDATE_PATH = "/api/scanning/v4/scanner_tasks/{task_id}"
SCANNER_TASKS_DELETE_V3_PATH = "/api/scanning/v3/scanner_tasks/{task_id}"
SCANNER_TASK_VALIDATION_PATH = "/api/scanning/v3/scanner_tasks/{task_id}/validation"
SCANNER_TASK_START_PATH = "/api/scanning/v3/scanner_tasks/{task_id}/start"
SCANNER_TASK_STOP_PATH = "/api/scanning/v3/scanner_tasks/{task_id}/stop"
SCANNER_TASK_CONNECTION_CHECK_START_PATH = "/api/scanning/v4/scanner_tasks/{task_id}/start_connection_check"
SCANNER_TASKS_LIST_V4_PATH = "/api/scanning/v4/scanner_tasks"
SCANNER_TASK_RUNS_PATH = "/api/scanning/v2/scanner_tasks/{task_id}/runs"
SCANNER_RUN_JOBS_PATH = "/api/scanning/v2/runs/{run_id}/jobs"
SCANNER_JOB_ERRORS_PATH = "/api/scanning/v2/jobs/{job_id}/job_errors"
CONNECTION_CHECK_PAYLOAD = {"mode": "connectionAndAccounts", "agentSelectionMode": "all"}

DEFAULT_SCOPE = "authorization offline_access mpx.api ptkb.api"

SOFTWARE_VULN_PDQL = """select(Host.IpAddress, Host.Fqdn, Host.Softs.Name as SoftName, Host.Softs.Version as SoftVersion,
  Host.Softs.@Vulners as SoftVulner, Host.Softs.@Vulners.CVEs as CVE, Host.Softs.@Vulners.SeverityRating as SeverityRating)
| sort(Host.IpAddress ASC, SoftName ASC, SoftVersion ASC, SoftVulner ASC, CVE ASC)"""

VULNER_PASSPORT_PDQL = """select(@VulnerPassport, compact(VulnerPassport.CVEs),
VulnerPassport.SeverityRating, VulnerPassport.Score,
VulnerPassport.IssueTime, VulnerPassport.PackageId,
VulnerPassport.PackageVersion, VulnerPassport.Metrics)
| limit(0)"""

TRENDING_VULNERABILITY_PDQL = """filter((VulnerPassport.IsTrend = true))
| select(@VulnerPassport, VulnerPassport.Score, VulnerPassport.Description,
VulnerPassport.IssueTime, VulnerPassport.IsTrendSince,
VulnerPassport.AffectedComponents.Vendor,
compact(VulnerPassport.AffectedComponents.Name))
| sort(VulnerPassport.IsTrendSince DESC)"""

ASSET_CARD_PDQL = "select(@Host, Host.OsName, Host.@CreationTime, Host.@UpdateTime) | sort(@Host ASC)"

# Container findings are exposed by a grouped Host -> DockerEngine -> Container
# query. The group headers are available through assets_grid/data, while the
# package/vulnerability rows used by the application come from
# assets_grid/group/data. Deployments may override the template when their asset
# model uses custom aliases, but must preserve the selected output fields.
DOCKER_VULNERABILITY_PDQL = os.getenv("MPVM_DOCKER_VULNERABILITY_PDQL") or """filter(
  Host.Softs<DockerEngine>
  and ${ASSET_SELECTOR}
)
| select(
  @Host,
  Host.Softs<DockerEngine> as Docker,
  Host.Softs<DockerEngine>.Containers as Container,
  Host.Softs<DockerEngine>.Containers.Id as ContainerId,
  Host.Softs<DockerEngine>.Containers.Image.ID as ImageId
)
| join(
  select(
    ImageSet.Images.Id as ImageId,
    ImageSet.Images.Packages as Package,
    ImageSet.Images.Packages.@Vulners as Vulner,
    ImageSet.Images.Packages.@Vulners.Status as VulnerStatus,
    ImageSet.Images.Packages.@Vulners.HowToFix as HowToFix
  )
  | filter(VulnerStatus not in ["Excluded", "Fixed"]) as Q,
  Q.ImageId = ImageId
)
| filter(Q.Vulner)
| select(@Host, Docker, Container, ContainerId, ImageId,
  Q.Package, Q.Vulner, Q.VulnerStatus, Q.HowToFix)
| sort(Q.Package ASC, Q.Vulner ASC)
| group(@Host, Docker, Container)
| sort(@Host ASC, Docker ASC, Container ASC)"""

ASSET_ID_PDQL = "select(Host.@Id as AssetId, @Host as HostName, Host.IpAddress as IpAddress)"
ASSET_RESOLUTION_PDQL = (
    "select(Host.@Id as AssetId, @Host as HostName, Host.IpAddress as IpAddress, "
    "Host.Fqdn as Fqdn, Host.@CreationTime as CreationTime, "
    "Host.@UpdateTime as UpdateTime)"
)
