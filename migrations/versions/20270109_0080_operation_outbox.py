"""Version operation sources and notify the projection in their transaction."""
from alembic import op

revision = "20270109_0080"
down_revision = "20270108_0079"
branch_labels = None
depends_on = None

SOURCES = (
    ("asset_card_build_jobs", "asset_card_build", "job_id", "status,stage,progress_percent,message,updated_at"),
    ("vulnerability_passport_detail_jobs", "passport_detail_sync", "job_id", "status,processed_count,message,updated_at"),
    ("scan_postprocess_runs", "scan_postprocess", "run_id", "status,stage,completed_count,failed_count,updated_at"),
    ("import_runs", "pdql_export", "id", "status,finished_at,row_count,asset_count,finding_count,error"),
    ("asset_removal_operations", "asset_removal", "id", "status,message,updated_at"),
)


def upgrade() -> None:
    op.execute("""
        ALTER TABLE operations ADD COLUMN source_revision bigint NOT NULL DEFAULT 0;
        ALTER TABLE runtime_outbox ADD COLUMN source_kind text, ADD COLUMN source_key text,
            ADD COLUMN source_revision bigint;
        CREATE INDEX operation_pending ON runtime_outbox(id)
            WHERE topic='OperationChanged' AND dispatched_at IS NULL AND payload_version=1;
        CREATE INDEX runtime_remediation_batches ON runtime_jobs((payload->>'parent'),state)
            WHERE kind='remediation_batch' AND payload ? 'parent';
        CREATE SEQUENCE operation_source_revision;
        CREATE FUNCTION version_operation_source() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            NEW.operation_revision := nextval('operation_source_revision');
            RETURN NEW;
        END $$;
        CREATE FUNCTION notify_operation_source() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO runtime_outbox(topic,asset_id,source_kind,source_key,source_revision)
            VALUES ('OperationChanged','',TG_ARGV[0],to_jsonb(NEW)->>TG_ARGV[1],NEW.operation_revision);
            RETURN NULL;
        END $$;
    """)
    for table, kind, key, columns in SOURCES:
        op.execute(f"""
            ALTER TABLE {table} ADD COLUMN operation_revision bigint NOT NULL DEFAULT 0;
            CREATE TRIGGER version_operation BEFORE INSERT OR UPDATE OF {columns} ON {table}
                FOR EACH ROW EXECUTE FUNCTION version_operation_source();
            CREATE TRIGGER enqueue_operation AFTER INSERT OR UPDATE OF {columns} ON {table}
                FOR EACH ROW EXECUTE FUNCTION notify_operation_source('{kind}','{key}');
        """)


def downgrade() -> None:
    for table, *_ in SOURCES:
        op.execute(f"""
            DROP TRIGGER enqueue_operation ON {table};
            DROP TRIGGER version_operation ON {table};
            ALTER TABLE {table} DROP COLUMN operation_revision;
        """)
    op.execute("""
        DROP FUNCTION notify_operation_source();
        DROP FUNCTION version_operation_source();
        DROP SEQUENCE operation_source_revision;
        DROP INDEX operation_pending;
        DROP INDEX runtime_remediation_batches;
        DELETE FROM runtime_outbox WHERE topic='OperationChanged';
        ALTER TABLE runtime_outbox DROP COLUMN source_kind, DROP COLUMN source_key, DROP COLUMN source_revision;
        ALTER TABLE operations DROP COLUMN source_revision;
    """)
