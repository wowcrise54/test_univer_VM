"""Converge both 0083 layouts and invalidate changed outputs in the shared save state."""
from alembic import context, op

revision = "20270113_0084"
down_revision = "20270112_0083"
branch_labels = None
depends_on = None

SECTIONS = {
    "nodes": "nodes",
    "collections": "collections",
    "collection_items": "collections",
    "table_rows": "table_rows",
    "search_fields": "search",
    "search_field_catalog": "search",
    "software_inventory": "inventory",
}
EVENTS = {
    "INSERT": "REFERENCING NEW TABLE AS incoming_rows",
    "UPDATE": "REFERENCING OLD TABLE AS previous_rows NEW TABLE AS incoming_rows",
    "DELETE": "REFERENCING OLD TABLE AS previous_rows",
    "TRUNCATE": "",
}


def _normalize_0083() -> None:
    # The unmerged pipeline branch used the same Alembic revision as main.
    # Only its derived markers and triggers differ. Never stamp past missing DDL.
    if context.is_offline_mode():
        return
    canonical, preview = op.get_bind().exec_driver_sql("""
        SELECT to_regclass('asset_card_save_state') IS NOT NULL,
               to_regclass('card_section_versions') IS NOT NULL
    """).one()
    if canonical and not preview:
        return
    if canonical or not preview:
        raise RuntimeError("Ambiguous card schema at revision 20270112_0083")
    for table in SECTIONS:
        for event in EVENTS:
            op.execute(f"DROP TRIGGER invalidate_{event} ON asset_card_{table}")
    op.execute("""
        DROP TRIGGER invalidate_documents ON asset_cards;
        DROP FUNCTION invalidate_card_documents();
        DROP FUNCTION invalidate_card_section();
        DROP TABLE card_section_versions;
        DROP TRIGGER risk_membership_reset ON asset_cards;
        DROP TRIGGER risk_membership ON asset_cards;
        DROP FUNCTION touch_card_membership();
        ALTER TABLE snapshot_revisions DROP COLUMN card_membership;
    """)
    op.get_context().script.get_revision(down_revision).module.upgrade()


def upgrade() -> None:
    _normalize_0083()
    op.execute("""
        CREATE FUNCTION invalidate_card_documents() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            DELETE FROM asset_card_save_state WHERE asset_id=OLD.asset_id;
            RETURN NULL;
        END $$;
        CREATE TRIGGER invalidate_documents AFTER UPDATE OF nodes_json,collections_json,table_rows_json,vulnerabilities_json
            ON asset_cards FOR EACH ROW EXECUTE FUNCTION invalidate_card_documents();

        CREATE FUNCTION invalidate_card_section() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP='TRUNCATE' THEN
                UPDATE asset_card_save_state SET signatures=signatures-TG_ARGV[0]
                    WHERE signatures ? TG_ARGV[0];
            ELSE
                IF TG_OP <> 'INSERT' THEN
                    UPDATE asset_card_save_state SET signatures=signatures-TG_ARGV[0]
                        WHERE signatures ? TG_ARGV[0] AND asset_id IN (SELECT DISTINCT asset_id FROM previous_rows);
                END IF;
                IF TG_OP <> 'DELETE' THEN
                    UPDATE asset_card_save_state SET signatures=signatures-TG_ARGV[0]
                        WHERE signatures ? TG_ARGV[0] AND asset_id IN (SELECT DISTINCT asset_id FROM incoming_rows);
                END IF;
            END IF;
            RETURN NULL;
        END $$;
    """)
    for table, section in SECTIONS.items():
        for event, refs in EVENTS.items():
            op.execute(f"""CREATE TRIGGER invalidate_{event} AFTER {event} ON asset_card_{table}
                {refs} FOR EACH STATEMENT EXECUTE FUNCTION invalidate_card_section('{section}')""")


def downgrade() -> None:
    # Always return to main's 0083, including databases upgraded from the preview.
    for table in SECTIONS:
        for event in EVENTS:
            op.execute(f"DROP TRIGGER invalidate_{event} ON asset_card_{table}")
    op.execute("""
        DROP TRIGGER invalidate_documents ON asset_cards;
        DROP FUNCTION invalidate_card_documents();
        DROP FUNCTION invalidate_card_section();
    """)
