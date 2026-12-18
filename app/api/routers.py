from fastapi import APIRouter

from .asset_groups import router as asset_groups_router
from .attention import router as attention_router
from .compliance import dashboard_router as compliance_dashboard_router
from .compliance import report_router as compliance_report_router
from .health import router as health_router
from .mcp_read import router as mcp_read_router
from .mcp_tokens import router as mcp_tokens_router
from .remediation import coverage_router
from .remediation import router as remediation_router
from .risk import router as risk_router
from .scanner_task_folders import router as scanner_task_folders_router
from .scanner_task_runs import router as scanner_task_runs_router
from .task_presets import router as task_presets_router
from .team_tasks import router as team_tasks_router
from .vm import router as vm_router
from .vulnerabilities import router as vulnerabilities_router

system_router = APIRouter(tags=["system"])
session_router = APIRouter(tags=["session"])
tasks_router = APIRouter(tags=["scanner-tasks"])
operations_router = APIRouter(tags=["operations"])
imports_router = APIRouter(tags=["imports-exports"])
assets_router = APIRouter(tags=["assets"])
asset_cards_router = APIRouter(tags=["asset-cards"])
asset_query_router = APIRouter(tags=["asset-query"])
passports_router = APIRouter(tags=["vulnerability-passports"])
diagnostics_router = APIRouter(tags=["diagnostics"])
automations_router = APIRouter(prefix="/api/automations", tags=["automations"])
notifications_router = APIRouter(prefix="/api/notifications", tags=["notifications"])
auth_router = APIRouter(prefix="/api/auth", tags=["application-auth"])


API_ROUTERS = (
    auth_router,
    mcp_tokens_router,
    mcp_read_router,
    system_router,
    health_router,
    session_router,
    tasks_router,
    scanner_task_folders_router,
    scanner_task_runs_router,
    task_presets_router,
    team_tasks_router,
    operations_router,
    imports_router,
    assets_router,
    asset_groups_router,
    asset_cards_router,
    asset_query_router,
    passports_router,
    diagnostics_router,
    automations_router,
    notifications_router,
    vulnerabilities_router,
    compliance_dashboard_router,
    compliance_report_router,
    remediation_router,
    coverage_router,
    risk_router,
    vm_router,
    attention_router,
)
