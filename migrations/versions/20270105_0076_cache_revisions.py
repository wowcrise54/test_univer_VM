"""Invalidate snapshots across processes, once per data source and transaction."""
from alembic import op

revision = "20270105_0076"
down_revision = "20270104_0075"
branch_labels = None
depends_on = None

SOURCES = {
    "remediation_cases": "remediation",
    "remediation_sla_policy": "remediation",
    "asset_cards": "coverage",
    "assets": "coverage",
    "asset_card_vulnerability_groups": "coverage",
    "vulnerability_passports": "passports",
}


def upgrade() -> None:
    op.execute("""
        CREATE TABLE snapshot_revisions (
            slot integer PRIMARY KEY,
            remediation bigint NOT NULL DEFAULT 0,
            coverage bigint NOT NULL DEFAULT 0,
            passports bigint NOT NULL DEFAULT 0
        );
        CREATE FUNCTION touch_snapshot_revision() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            scope text := TG_ARGV[0];
            flag text := 'mpvm.touched_' || scope;
        BEGIN
            IF current_setting(flag, true) = 'yes' THEN RETURN NULL; END IF;
            PERFORM set_config(flag, 'yes', true);
            INSERT INTO snapshot_revisions (slot, remediation, coverage, passports)
            VALUES ((txid_current() % 128)::integer, (scope='remediation')::int,
                    (scope='coverage')::int, (scope='passports')::int)
            ON CONFLICT (slot) DO UPDATE SET
                remediation=snapshot_revisions.remediation+EXCLUDED.remediation,
                coverage=snapshot_revisions.coverage+EXCLUDED.coverage,
                passports=snapshot_revisions.passports+EXCLUDED.passports;
            IF scope = 'passports' THEN
                INSERT INTO runtime_outbox(topic,asset_id) VALUES ('PassportCatalogUpdated','');
            END IF;
            RETURN NULL;
        END $$;
    """)
    for table, scope in SOURCES.items():
        op.execute(f"""CREATE TRIGGER snapshot_revision AFTER INSERT OR UPDATE OR DELETE
            ON {table} FOR EACH STATEMENT EXECUTE FUNCTION touch_snapshot_revision('{scope}')""")


def downgrade() -> None:
    for table in SOURCES:
        op.execute(f"DROP TRIGGER snapshot_revision ON {table}")
    op.execute("DROP FUNCTION touch_snapshot_revision(); DROP TABLE snapshot_revisions")
