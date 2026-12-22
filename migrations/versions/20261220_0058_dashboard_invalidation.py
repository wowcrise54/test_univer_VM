"""Avoid rebuilding populations for display fields and fix wording."""

from alembic import op

from app.repositories.vulnerabilities import _passport_fix_sql

revision = "20261220_0058"
down_revision = "20261220_0057"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Metadata is read for at most eight hosts in the same snapshot as the
    # ranking. last_seen still affects both CTI eligibility and list ordering.
    op.execute("DROP TRIGGER invalidate_vulnerability_dashboard ON asset_cards")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard AFTER TRUNCATE ON asset_cards
        FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("""
        CREATE TRIGGER dashboard_card_write AFTER INSERT OR DELETE ON asset_cards
        FOR EACH ROW EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("""
        CREATE TRIGGER dashboard_card_change AFTER UPDATE OF asset_id, last_seen ON asset_cards
        FOR EACH ROW WHEN (OLD.asset_id IS DISTINCT FROM NEW.asset_id OR OLD.last_seen IS DISTINCT FROM NEW.last_seen)
        EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    # Text-only transactions still invalidate the fix filters until checked.
    # A change of membership in ANY row of the transaction takes precedence.
    op.execute("ALTER TABLE vulnerability_dashboard_dirty ADD COLUMN text_only boolean NOT NULL DEFAULT false")
    op.execute("""
        CREATE FUNCTION dashboard_fix_text() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only, text_only)
            VALUES (pg_current_xact_id(), true, TG_LEVEL = 'STATEMENT')
            ON CONFLICT (writer, fixes_only) DO UPDATE SET text_only = false
            WHERE vulnerability_dashboard_dirty.text_only AND NOT excluded.text_only;
            RETURN NULL;
        END $$
    """)
    op.execute(f"""
        CREATE FUNCTION dashboard_has_fix(doc text) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
        BEGIN
            RETURN (SELECT {_passport_fix_sql('p')} IS NOT NULL FROM (SELECT doc::jsonb AS raw_detail_json) p);
        EXCEPTION WHEN data_exception THEN
            -- Legacy catalog rows can contain plain text. Allow their repair.
            RETURN NULL;
        END
        $$
    """)
    op.execute("DROP TRIGGER invalidate_vulnerability_dashboard_fixes ON vulnerability_passports")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard_fixes AFTER UPDATE OF raw_detail_json
        ON vulnerability_passports FOR EACH STATEMENT EXECUTE FUNCTION dashboard_fix_text()
    """)
    op.execute("""
        CREATE TRIGGER dashboard_fix_membership AFTER UPDATE OF raw_detail_json ON vulnerability_passports
        FOR EACH ROW WHEN (dashboard_has_fix(OLD.raw_detail_json)
                         IS DISTINCT FROM dashboard_has_fix(NEW.raw_detail_json))
        EXECUTE FUNCTION dashboard_fix_text()
    """)
    # The native rollups have row-change triggers only. TRUNCATE fires none
    # of them and must not leave the early summary with phantom findings.
    op.execute("""
        CREATE FUNCTION dashboard_clear_native() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            DELETE FROM vulnerability_rollup;
            DELETE FROM vulnerability_host_rollup;
            RETURN NULL;
        END $$
    """)
    op.execute("""
        CREATE TRIGGER dashboard_native_truncate AFTER TRUNCATE ON asset_card_vulnerabilities
        FOR EACH STATEMENT EXECUTE FUNCTION dashboard_clear_native()
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER dashboard_native_truncate ON asset_card_vulnerabilities")
    op.execute("DROP FUNCTION dashboard_clear_native()")
    op.execute("DROP TRIGGER dashboard_fix_membership ON vulnerability_passports")
    op.execute("DROP TRIGGER invalidate_vulnerability_dashboard_fixes ON vulnerability_passports")
    op.execute("DROP FUNCTION dashboard_has_fix(text)")
    op.execute("DROP FUNCTION dashboard_fix_text()")
    op.execute("ALTER TABLE vulnerability_dashboard_dirty DROP COLUMN text_only")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard_fixes AFTER UPDATE OF raw_detail_json
        ON vulnerability_passports FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty('fixes')
    """)
    op.execute("DROP TRIGGER dashboard_card_change ON asset_cards")
    op.execute("DROP TRIGGER dashboard_card_write ON asset_cards")
    op.execute("DROP TRIGGER invalidate_vulnerability_dashboard ON asset_cards")
    op.execute("""
        CREATE TRIGGER invalidate_vulnerability_dashboard AFTER INSERT OR DELETE OR TRUNCATE OR
        UPDATE OF asset_id, display_name, hostname, fqdn, ip_address, os_name, os_version, asset_type, last_seen
        ON asset_cards FOR EACH STATEMENT EXECUTE FUNCTION mark_vulnerability_dashboard_dirty()
    """)
    op.execute("""
        INSERT INTO vulnerability_dashboard_dirty(writer, fixes_only)
        VALUES (pg_current_xact_id(), false) ON CONFLICT DO NOTHING
    """)
