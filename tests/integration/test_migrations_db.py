"""Integration: real migration, schema and repository verification over PostgreSQL.

Drives the real Alembic chain (``migrations/``) inside the Docker test stack
against a **throwaway** scratch database (so a downgrade never touches the
shared ``mpvm_test`` schema) and asserts, against the *observed* behaviour of
the real migrations:

* the migration graph has a single, expected head (``EXPECTED_HEAD``);
* a full ``base -> head`` upgrade materialises the migration-created tables,
  the 0011/0018/0022 columns and the 0023 index, and seeds the SLA policy;
* ``downgrade base`` empties ``alembic_version`` and drops the 0011/0006/0008
  tables plus the 0011/0018/0022 columns and the 0023 index, while leaving the
  expand/contract 0002 ``notifications`` table in place (its downgrade is a
  deliberate no-op that preserves operator history);
* a re-upgrade to head restores every dropped artefact; and
* the real repositories (notifications, saved views, remediation SLA policy)
  round-trip their data against the migrated schema.

Migration facts below were verified by driving the chain on a live scratch
database, not assumed from the source.
"""

from __future__ import annotations

import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest

from app import db, main

# Repository root (holds alembic.ini); resolved from this file so the tests run
# both in the Docker test stack and on a plain CI checkout.
PROJECT_ROOT = Path(__file__).resolve().parents[2]

EXPECTED_HEAD = "20270112_0083"
HEAD_PARENT = "20260910_0022"

# Tables created by migrations that a full upgrade must materialise and a
# downgrade to base must drop (verified: all absent at base, restored on re-upgrade).
DROPPED_AT_BASE = {
    "asset_card_save_state", "passport_link_progress",
    "vulnerability_docker_fields",
    "primary_native_keys", "primary_shared", "primary_cards", "primary_selectors", "primary_refs", "primary_totals",
    "vulnerability_dashboard_edits",
    "vulnerability_dashboard_population_hosts",
    "vulnerability_dashboard_changes",
    "vulnerability_dashboard_compact",
    "vulnerability_dashboard_hosts",
    "vulnerability_dashboard_selectors",
    "vulnerability_dashboard_inventory",
    "vulnerability_dashboard_primary",
    "vulnerability_dashboard_rows",
    "vulnerability_dashboard_details",
    "vulnerability_dashboard_parts",
    "vulnerability_dashboard_refs",
    "vulnerability_dashboard_summary",
    "vulnerability_dashboard_dirty",
    "vulnerability_dashboard_cti",
    "vm_workflow_runs",       # 0011
    "vm_workflow_steps",      # 0011
    "remediation_cases",      # 0006
    "remediation_campaigns",  # 0010
    "remediation_sla_policy", # 0006 (seeded with policy_id=1)
    "app_roles",              # 0008
    "app_role_permissions",   # 0008
    "scanner_task_folders",   # 0026
    "scanner_task_folder_assignments",  # 0026
    "scan_task_presets",      # 0028
    "scan_task_preset_roles", # 0028
    "app_mcp_tokens",         # 0034
    "vulnerability_rollup",   # 0037
    "vulnerability_host_rollup",  # 0037
    "team_task_folders",       # 0040
    "team_task_folder_assignments",  # 0040
}

# 0002 uses the expand/contract strategy: its downgrade is a no-op that keeps
# operator history, so the notifications table SURVIVES a downgrade to base.
EXPAND_CONTRACT_TABLE = "notifications"

# (table, column) pairs added by migrations that a downgrade to base must drop
# and a re-upgrade must restore (verified: all dropped at base, restored on re-upgrade).
ALTERED_COLUMNS = {
    ("remediation_cases", "verification_status"),   # 0011
    ("remediation_campaigns", "asset_group_id"),    # 0018
    ("vulnerability_passports", "exploitation_evidence"),  # 0022 (generated)
    ("vulnerability_passports", "exploitation_evidence_source"),  # 0025 (generated)
    ("scan_tasks", "preset_id"),             # 0028
    ("scan_tasks", "preset_asset_groups"),   # 0028
    ("scan_tasks", "preset_targets"),        # 0029
    ("asset_card_vulnerabilities", "selector"),  # 0036
    ("scan_tasks", "team_schedule_override"),  # 0040
}

INDEX_0023 = "idx_asset_card_vulnerability_passports_finding"
INDEX_0024 = "idx_remediation_cases_passport_internal_id"
UNIQUE_0024 = "uq_active_passport_catalog_refresh"
INDEX_0026 = "idx_scanner_task_folder_assignments_folder"
INDEX_0036 = "idx_asset_card_vulnerabilities_selector"
INDEX_0053 = "idx_asset_card_vulnerabilities_normalized_cve"
INDEX_0037 = "idx_vulnerability_rollup_default_order"
INDEX_0037_HOSTS = "idx_vulnerability_host_rollup_top"
INDEXES_0035 = (
    "idx_asset_card_vulnerabilities_vulnerability_id_trgm",
    "idx_asset_card_vulnerabilities_cve_name_trgm",
    "idx_asset_card_vulnerabilities_name_trgm",
    "idx_asset_card_vulnerability_groups_name_trgm",
    "idx_vulnerability_passports_internal_id_trgm",
    "idx_vulnerability_passports_external_id_trgm",
    "idx_vulnerability_passports_name_trgm",
    "idx_vulnerability_passports_package_id_trgm",
    "idx_vulnerability_passports_package_version_trgm",
    "idx_vulnerability_passports_cves_json_trgm",
)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _scratch_url(name: str) -> str:
    """Build a URL for a new database on the same server, keeping credentials."""
    scheme, rest = db.DATABASE_URL.split("://", 1)
    auth = rest.partition("/")[0]  # "user:pass@host:port"
    return f"{scheme}://{auth}/{name}"


def _run_alembic(database_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run an ``alembic`` subcommand against ``database_url``; assert it succeeds."""
    env = dict(os.environ, MPVM_DATABASE_URL=database_url)
    completed = subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        env=env,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert completed.returncode == 0, (
        f"alembic {' '.join(args)} failed:\n{completed.stdout}\n{completed.stderr}"
    )
    return completed


@contextmanager
def _conn(database_url: str):
    conn = psycopg.connect(database_url, autocommit=True, connect_timeout=10)
    try:
        yield conn
    finally:
        conn.close()


def _tables(database_url: str) -> set[str]:
    with _conn(database_url) as conn:
        rows = conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='public'"
        ).fetchall()
    return {row[0] for row in rows}  # raw psycopg returns tuples, not dicts


def _current_revisions(database_url: str) -> list[str]:
    with _conn(database_url) as conn:
        row_exists = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM information_schema.tables "
            "WHERE table_name='alembic_version')"
        ).fetchone()
        if not (row_exists and row_exists[0]):
            return []
        rows = conn.execute("SELECT version_num FROM alembic_version").fetchall()
    return [row[0] for row in rows]


def _has_column(database_url: str, table: str, column: str) -> bool:
    with _conn(database_url) as conn:
        row = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM information_schema.columns "
            "WHERE table_name=%s AND column_name=%s)",
            (table, column),
        ).fetchone()
    return bool(row and row[0])


def _has_index(database_url: str, index_name: str) -> bool:
    with _conn(database_url) as conn:
        row = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE indexname=%s)",
            (index_name,),
        ).fetchone()
    return bool(row and row[0])


def _sla_seed_present(database_url: str) -> bool:
    with _conn(database_url) as conn:
        row = conn.execute(
            "SELECT EXISTS(SELECT 1 FROM remediation_sla_policy WHERE policy_id=1)"
        ).fetchone()
    return bool(row and row[0])


# --------------------------------------------------------------------------- #
# migration graph
# --------------------------------------------------------------------------- #
def test_two_processes_can_upgrade_the_same_previous_head(migrated_db):
    import time
    from concurrent.futures import ThreadPoolExecutor

    from tests.conftest import scratch_database

    with scratch_database() as name:
        url = _scratch_url(name)
        _run_alembic(url, "upgrade", "20270108_0079")
        with ThreadPoolExecutor(2) as pool, _conn(url) as blocker:
            with blocker.transaction():
                blocker.execute("LOCK TABLE operations IN SHARE MODE")
                upgrades = [pool.submit(_run_alembic, url, "upgrade", "head") for _ in range(2)]
                deadline = time.monotonic() + 55
                while time.monotonic() < deadline:
                    blocker.execute("SELECT pg_stat_clear_snapshot()")
                    waiting = blocker.execute("""
                        SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'
                    """).fetchone()[0]
                    if waiting >= 2:
                        break
                    time.sleep(0.1)
                assert waiting == 2, "Both migrators must reach the controlled overlap"
            for upgrade in upgrades:
                upgrade.result(timeout=30)
        assert _current_revisions(url) == [EXPECTED_HEAD]
        assert _has_index(url, "runtime_remediation_batches")
        _run_alembic(url, "downgrade", "20270108_0079")
        assert _current_revisions(url) == ["20270108_0079"]
        _run_alembic(url, "upgrade", "head")
        assert _current_revisions(url) == [EXPECTED_HEAD]


def test_generated_evidence_resolves_with_pg_restore_search_path(migrated_db):
    with _conn(db.DATABASE_URL) as conn, conn.transaction():
        conn.execute("SET LOCAL search_path=''")
        result = conn.execute("""SELECT public.risk_exploit_state('{"exploit":true}',NULL,NULL),
                                  public.risk_exploit_source(NULL,'{"exploit":false}',NULL)""").fetchone()
        assert tuple(result) == (True, "metrics_json:exploit")


def test_alembic_graph_has_single_expected_head(migrated_db):
    heads = _run_alembic(db.DATABASE_URL, "heads")
    current = _run_alembic(db.DATABASE_URL, "current")

    # Exactly one head, and it is the expected revision.
    head_lines = [ln.strip() for ln in heads.stdout.splitlines() if ln.strip()]
    assert len(head_lines) == 1, f"expected a single head, got:\n{heads.stdout}"
    assert EXPECTED_HEAD in head_lines[0], f"unexpected head line: {head_lines[0]!r}"
    assert "(head)" in head_lines[0], f"head marker missing: {head_lines[0]!r}"

    # The shared (already-migrated) test database is at that head.
    assert EXPECTED_HEAD in current.stdout, f"current revision is not {EXPECTED_HEAD}:\n{current.stdout}"


# --------------------------------------------------------------------------- #
# full base <-> head round-trip on a scratch database
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("parent", ["20261214_0058", "20261229_0069"])
def test_upgrade_from_either_runtime_or_dashboard_head(migrated_db, parent):
    from tests.conftest import scratch_database

    with scratch_database() as name:
        url = _scratch_url(name)
        _run_alembic(url, "upgrade", parent)
        assert _current_revisions(url) == [parent]
        if parent == "20261214_0058":
            with _conn(url) as conn:
                conn.execute("INSERT INTO mpvm_capacity(endpoint, capacity) VALUES ('probe', 3)")

        _run_alembic(url, "upgrade", "head")
        assert _current_revisions(url) == [EXPECTED_HEAD]
        assert {"mpvm_capacity", "mpvm_permits", "runtime_jobs", "asset_passport_refresh"} <= _tables(url)
        assert _has_column(url, "asset_card_vulnerability_passports", "link_revision")
        assert _has_column(url, "asset_card_vulnerability_passports", "match_confidence")
        assert _has_column(url, "asset_card_vulnerability_passports", "version_status")
        assert _has_column(url, "asset_card_vulnerability_passports", "inferred_cve")
        assert _has_index(url, "ix_passport_bdu")
        if parent == "20261214_0058":
            with _conn(url) as conn:
                assert conn.execute("SELECT capacity FROM mpvm_capacity WHERE endpoint='probe'").fetchone() == (3,)


def test_passport_evidence_upgrade_repairs_os_without_relinking(migrated_db):
    from tests.conftest import scratch_database

    with scratch_database() as name:
        url = _scratch_url(name)
        _run_alembic(url, "upgrade", "20261230_0070")
        with _conn(url) as conn:
            conn.execute("""
                INSERT INTO vulnerability_passports
                    (internal_id,package_id,raw_detail_json,first_seen,last_seen)
                VALUES ('deb','vm.debian_project','{"links":["https://ubuntu.com/"]}','1','1')
            """)
            conn.execute("INSERT INTO asset_cards(asset_id,first_seen,last_seen) VALUES ('a','1','1')")
            conn.execute("""
                INSERT INTO asset_card_vulnerability_groups
                    (asset_id,source_type,collection_type,collection_id,group_order,updated_at)
                VALUES ('a','software','test','g',0,'1')
            """)
            conn.execute("""
                INSERT INTO asset_card_vulnerabilities(asset_id,group_id,updated_at)
                SELECT 'a',id,'1' FROM asset_card_vulnerability_groups
            """)
            conn.execute("""
                INSERT INTO asset_card_vulnerability_passports
                    (asset_vulnerability_id, passport_internal_id, match_method, linked_at)
                SELECT id,'deb','cve_generic','original' FROM asset_card_vulnerabilities
            """)
            assert conn.execute("SELECT os_family FROM vulnerability_passport_os_family").fetchone() == ("ubuntu",)
        _run_alembic(url, "upgrade", "head")
        with _conn(url) as conn:
            assert conn.execute("SELECT os_family FROM vulnerability_passport_os_family").fetchone() == ("debian",)
            assert conn.execute("""
                SELECT passport_internal_id,match_method,linked_at,match_confidence,version_status,inferred_cve
                FROM asset_card_vulnerability_passports
            """).fetchall() == [("deb", "cve_generic", "original", None, None, None)]
        _run_alembic(url, "downgrade", "20261230_0070")
        assert not _has_column(url, "asset_card_vulnerability_passports", "match_confidence")
        with _conn(url) as conn:
            assert conn.execute("SELECT os_family FROM vulnerability_passport_os_family").fetchone() == ("ubuntu",)


def test_migration_roundtrip_base_to_head_and_back(migrated_db):
    from tests.conftest import scratch_database

    with scratch_database() as name:
        url = _scratch_url(name)

        # 1. Fresh scratch DB: empty, upgrade to head.
        assert _tables(url) == set(), "scratch database should start empty"
        _run_alembic(url, "upgrade", "head")
        assert _current_revisions(url) == [EXPECTED_HEAD]
        assert DROPPED_AT_BASE <= _tables(url), "upgrade missing migration tables"
        assert EXPAND_CONTRACT_TABLE in _tables(url)
        assert _has_index(url, INDEX_0023), "0023 index missing after upgrade"
        assert _has_index(url, INDEX_0024), "0024 FK index missing after upgrade"
        assert _has_index(url, UNIQUE_0024), "0024 concurrency index missing after upgrade"
        assert _has_index(url, INDEX_0026), "0026 folder assignment index missing after upgrade"
        for index_name in INDEXES_0035:
            assert _has_index(url, index_name), f"0035 {index_name} missing after upgrade"
        assert _has_index(url, INDEX_0036), "0036 selector index missing after upgrade"
        assert _has_index(url, INDEX_0053)
        assert _has_column(url, "vulnerability_dashboard_dirty", "passport_id")
        for name in ("dashboard_population_asset_idx", "dashboard_population_top_idx",
                     "vulnerability_dashboard_hosts_pkey", "vulnerability_dashboard_selectors_pkey"):
            assert _has_index(url, name)
        for name in ("dashboard_delta_hosts", "dashboard_delta_selectors"):
            assert not _has_index(url, name)
        assert _has_index(url, "idx_search_field_catalog_order")
        assert _has_index(url, "idx_remediation_case_history")
        assert _has_index(url, "circl_osv_cves_idx")
        assert _has_index(url, "circl_osv_packages_idx")
        assert _has_index(url, "circl_postgresql_advisories_idx")
        assert _has_index(url, INDEX_0037), "0037 rollup index missing after upgrade"
        assert _has_index(url, INDEX_0037_HOSTS), "0037 host rollup index missing after upgrade"
        for table, column in ALTERED_COLUMNS:
            assert _has_column(url, table, column), f"{table}.{column} missing after upgrade"
        assert _sla_seed_present(url), "remediation_sla_policy seed missing after upgrade"

        # 2. Downgrade the whole chain to base: alembic_version empties, the
        #    0011/0006/0008/0010 tables and 0011/0018/0022 columns are dropped,
        #    the 0023 index is gone, but the expand/contract notifications table
        #    is intentionally preserved.
        _run_alembic(url, "downgrade", "base")
        assert _current_revisions(url) == [], "alembic_version should be empty at base"
        base_tables = _tables(url)
        assert not (DROPPED_AT_BASE & base_tables), (
            f"tables should be dropped at base, still present: {DROPPED_AT_BASE & base_tables}"
        )
        assert EXPAND_CONTRACT_TABLE in base_tables, "expand/contract table should survive base"
        for table, column in ALTERED_COLUMNS:
            assert not _has_column(url, table, column), f"{table}.{column} should be dropped at base"
        assert not _has_index(url, INDEX_0023), "0023 index should be dropped at base"
        assert not _has_index(url, INDEX_0024), "0024 FK index should be dropped at base"
        assert not _has_index(url, UNIQUE_0024), "0024 concurrency index should be dropped at base"
        assert not _has_index(url, INDEX_0026), "0026 folder assignment index should be dropped at base"
        for index_name in INDEXES_0035:
            assert not _has_index(url, index_name), f"0035 {index_name} should be dropped at base"
        assert not _has_index(url, INDEX_0036), "0036 selector index should be dropped at base"
        assert not _has_index(url, INDEX_0053)
        assert not _has_index(url, "idx_search_field_catalog_order")
        assert not _has_index(url, "idx_remediation_case_history")
        assert not _has_index(url, "circl_osv_cves_idx")
        assert not _has_index(url, "circl_osv_packages_idx")
        assert not _has_index(url, "circl_postgresql_advisories_idx")
        assert not _has_index(url, INDEX_0037), "0037 rollup index should be dropped at base"
        assert not _has_index(url, INDEX_0037_HOSTS), "0037 host rollup index should be dropped at base"

        # 3. Re-upgrade to head: everything is restored.
        _run_alembic(url, "upgrade", "head")
        assert _current_revisions(url) == [EXPECTED_HEAD]
        assert DROPPED_AT_BASE <= _tables(url), "re-upgrade missing migration tables"
        assert EXPAND_CONTRACT_TABLE in _tables(url)
        assert _has_index(url, INDEX_0023), "0023 index missing after re-upgrade"
        assert _has_index(url, INDEX_0024), "0024 FK index missing after re-upgrade"
        assert _has_index(url, UNIQUE_0024), "0024 concurrency index missing after re-upgrade"
        assert _has_index(url, INDEX_0026), "0026 folder assignment index missing after re-upgrade"
        for index_name in INDEXES_0035:
            assert _has_index(url, index_name), f"0035 {index_name} missing after re-upgrade"
        assert _has_index(url, INDEX_0036), "0036 selector index missing after re-upgrade"
        assert _has_index(url, INDEX_0053)
        assert _has_index(url, "idx_search_field_catalog_order")
        assert _has_index(url, "idx_remediation_case_history")
        assert _has_index(url, INDEX_0037), "0037 rollup index missing after re-upgrade"
        assert _has_index(url, INDEX_0037_HOSTS), "0037 host rollup index missing after re-upgrade"
        for table, column in ALTERED_COLUMNS:
            assert _has_column(url, table, column), f"{table}.{column} missing after re-upgrade"
        assert _sla_seed_present(url), "remediation_sla_policy seed missing after re-upgrade"


def _seed_sla_policy(url: str) -> None:
    """Re-create the single SLA policy row (0006 seeds it on fresh installs)."""
    with _conn(url) as conn:
        conn.execute(
            "INSERT INTO remediation_sla_policy (policy_id) VALUES (1) "
            "ON CONFLICT (policy_id) DO NOTHING"
        )


# --------------------------------------------------------------------------- #
# 0023 idempotency (its upgrade is CREATE INDEX IF NOT EXISTS)
# --------------------------------------------------------------------------- #
def test_migration_0023_is_idempotent(migrated_db):
    from tests.conftest import scratch_database

    with scratch_database() as name:
        url = _scratch_url(name)

        # Fresh install: the baseline schema_statements already creates the index,
        # so upgrading through 0023 must not fail with a duplicate-index error.
        _run_alembic(url, "upgrade", "20260911_0023")
        assert _current_revisions(url) == ["20260911_0023"]
        assert _has_index(url, INDEX_0023)

        # Downgrade one step (drops the index) then re-apply 0023.
        _run_alembic(url, "downgrade", "-1")
        assert _current_revisions(url) == [HEAD_PARENT]
        assert not _has_index(url, INDEX_0023), "0023 index should be dropped by downgrade"

        _run_alembic(url, "upgrade", "20260911_0023")
        assert _current_revisions(url) == ["20260911_0023"]
        assert _has_index(url, INDEX_0023), "0023 index should be restored by upgrade"
        _run_alembic(url, "upgrade", "head")
        assert _current_revisions(url) == [EXPECTED_HEAD]
        assert _has_index(url, INDEX_0024)


# --------------------------------------------------------------------------- #
# repository round-trips against the migrated schema (shared test DB)
# --------------------------------------------------------------------------- #
def test_notifications_repository_roundtrip(test_db):
    repo = main.AUTOMATION_REPOSITORY
    created = repo.create_notification(
        level="info",
        title="migration-repo-probe",
        message="round-trip verification",
        event_type="test",
        details={"origin": "migrations_db"},
    )
    assert created.get("notification_id"), f"create_notification returned no id: {created}"
    assert created["title"] == "migration-repo-probe"

    listing = repo.list_notifications(unread_only=True)
    assert any(n.get("notification_id") == created["notification_id"] for n in listing["rows"]), (
        "created notification not present in unread listing"
    )
    assert int(listing["unread"]) >= 1

    assert repo.mark_notification_read(created["notification_id"]) is True
    after = repo.list_notifications(unread_only=True)
    assert all(n.get("notification_id") != created["notification_id"] for n in after["rows"]), (
        "notification should no longer be unread after mark_read"
    )


def test_saved_views_repository_roundtrip(test_db):
    repo = main.CONTAINER.repositories.operations
    saved = db.save_view(route="assets", name="migration-repo-view", filters={"q": "probe"})
    assert saved.get("id"), f"save_view returned no id: {saved}"

    views = repo.saved_views("assets")
    assert any(v.get("name") == "migration-repo-view" for v in views), (
        "saved view not present after save_view"
    )

    assert db.delete_saved_view(int(saved["id"])) is True
    views = repo.saved_views("assets")
    assert all(v.get("id") != saved["id"] for v in views), "saved view still present after delete"


def test_remediation_sla_policy_repository(test_db):
    # The test_db fixture truncates all tables (including the 0006 seed row), so
    # restore the single default policy row that a fresh migration install has.
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO remediation_sla_policy (policy_id) VALUES (1) "
            "ON CONFLICT (policy_id) DO NOTHING"
        )
    policy = main.CONTAINER.services.remediation.policy()
    # The 0006 migration seeds a single default policy row; the repository must
    # surface it with the documented positive defaults.
    assert policy, "remediation SLA policy not returned"
    assert int(policy.get("critical_days", 0)) > 0
    assert int(policy.get("high_days", 0)) > 0
    assert int(policy.get("medium_days", 0)) > 0
    assert int(policy.get("low_days", 0)) > 0
