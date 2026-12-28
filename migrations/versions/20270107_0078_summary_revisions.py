"""Version the remaining cross-process dashboard sources."""
from alembic import op

revision = "20270107_0078"
down_revision = "20270106_0077"
branch_labels = None
depends_on = None

SOURCES = {
    "operations": "workflow",
    "vm_workflow_runs": "workflow",
    "asset_contexts": "context",
    "asset_card_vulnerabilities": "findings",
    "asset_card_vulnerability_passports": "findings",
    "wazuh_asset_assessments": "findings",
}


def upgrade() -> None:
    op.execute("""
        ALTER TABLE snapshot_revisions
            ADD COLUMN workflow bigint NOT NULL DEFAULT 0,
            ADD COLUMN context bigint NOT NULL DEFAULT 0,
            ADD COLUMN findings bigint NOT NULL DEFAULT 0;
        CREATE FUNCTION touch_summary_revision() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            scope text := TG_ARGV[0];
            flag text := 'mpvm.touched_' || scope;
        BEGIN
            IF current_setting(flag,true)='yes' THEN RETURN NULL; END IF;
            PERFORM set_config(flag,'yes',true);
            INSERT INTO snapshot_revisions(slot,workflow,context,findings)
            VALUES ((txid_current()%128)::integer,(scope='workflow')::int,
                    (scope='context')::int,(scope='findings')::int)
            ON CONFLICT(slot) DO UPDATE SET
                workflow=snapshot_revisions.workflow+EXCLUDED.workflow,
                context=snapshot_revisions.context+EXCLUDED.context,
                findings=snapshot_revisions.findings+EXCLUDED.findings;
            RETURN NULL;
        END $$;
    """)
    for table, scope in SOURCES.items():
        update = "UPDATE OF status" if scope == "workflow" else "UPDATE"
        op.execute(f"""CREATE TRIGGER summary_revision AFTER INSERT OR {update} OR DELETE
            ON {table} FOR EACH STATEMENT EXECUTE FUNCTION touch_summary_revision('{scope}')""")


def downgrade() -> None:
    for table in SOURCES:
        op.execute(f"DROP TRIGGER summary_revision ON {table}")
    op.execute("""
        DROP FUNCTION touch_summary_revision();
        ALTER TABLE snapshot_revisions DROP COLUMN workflow, DROP COLUMN context, DROP COLUMN findings;
    """)
