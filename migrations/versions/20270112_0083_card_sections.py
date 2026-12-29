"""Transactional validity of derived card sections and risk membership revision."""
from alembic import op

revision = "20270112_0083"
down_revision = "20270111_0082"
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


def upgrade() -> None:
    op.execute("""
        CREATE TABLE card_section_versions (
            asset_id text NOT NULL REFERENCES asset_cards(asset_id) ON DELETE CASCADE,
            section text NOT NULL, digest text NOT NULL, PRIMARY KEY (asset_id, section)
        );
        CREATE FUNCTION invalidate_card_documents() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            DELETE FROM card_section_versions WHERE asset_id=OLD.asset_id
                AND section IN ('nodes','collections','table_rows');
            RETURN NULL;
        END $$;
        CREATE TRIGGER invalidate_documents AFTER UPDATE OF nodes_json,collections_json,table_rows_json
            ON asset_cards FOR EACH ROW EXECUTE FUNCTION invalidate_card_documents();

        CREATE FUNCTION invalidate_card_section() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP='TRUNCATE' THEN
                DELETE FROM card_section_versions WHERE section=TG_ARGV[0];
            ELSE
                IF TG_OP <> 'INSERT' THEN
                    DELETE FROM card_section_versions WHERE section=TG_ARGV[0]
                        AND asset_id IN (SELECT DISTINCT asset_id FROM previous_rows);
                END IF;
                IF TG_OP <> 'DELETE' THEN
                    DELETE FROM card_section_versions WHERE section=TG_ARGV[0]
                        AND asset_id IN (SELECT DISTINCT asset_id FROM incoming_rows);
                END IF;
            END IF;
            RETURN NULL;
        END $$;

        ALTER TABLE snapshot_revisions ADD COLUMN card_membership bigint NOT NULL DEFAULT 0;
        CREATE FUNCTION touch_card_membership() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF current_setting('mpvm.touched_membership', true) IS DISTINCT FROM 'yes' THEN
                PERFORM set_config('mpvm.touched_membership', 'yes', true);
                INSERT INTO snapshot_revisions(slot,card_membership) VALUES ((txid_current()%128)::int,1)
                ON CONFLICT(slot) DO UPDATE SET card_membership=snapshot_revisions.card_membership+1;
            END IF;
            RETURN NULL;
        END $$;
        CREATE TRIGGER risk_membership AFTER INSERT OR DELETE OR UPDATE OF asset_id ON asset_cards
            FOR EACH ROW EXECUTE FUNCTION touch_card_membership();
        CREATE TRIGGER risk_membership_reset AFTER TRUNCATE ON asset_cards
            FOR EACH STATEMENT EXECUTE FUNCTION touch_card_membership();
        DELETE FROM risk_projection;
    """)
    for table, section in SECTIONS.items():
        for event, refs in (
            ("INSERT", "REFERENCING NEW TABLE AS incoming_rows"),
            ("UPDATE", "REFERENCING OLD TABLE AS previous_rows NEW TABLE AS incoming_rows"),
            ("DELETE", "REFERENCING OLD TABLE AS previous_rows"),
            ("TRUNCATE", ""),
        ):
            op.execute(f"""CREATE TRIGGER invalidate_{event} AFTER {event} ON asset_card_{table}
                {refs} FOR EACH STATEMENT EXECUTE FUNCTION invalidate_card_section('{section}')""")


def downgrade() -> None:
    for table in SECTIONS:
        for event in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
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
        DELETE FROM risk_projection;
    """)
