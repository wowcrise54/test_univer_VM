"""Version queue messages and track the source keys of the shared risk summary."""
from alembic import op

revision = "20270108_0079"
down_revision = "20270107_0078"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE runtime_jobs
            ADD COLUMN payload_version smallint NOT NULL DEFAULT 1,
            ADD COLUMN queued_at timestamptz NOT NULL DEFAULT now(),
            ADD COLUMN claimed_at timestamptz;
        ALTER TABLE runtime_nodes ADD COLUMN metrics jsonb NOT NULL DEFAULT '{}';
        ALTER TABLE runtime_outbox ADD COLUMN payload_version smallint NOT NULL DEFAULT 1,
            ADD COLUMN changed_keys text[];
        CREATE INDEX runtime_pending_risk ON runtime_outbox(id)
            WHERE dispatched_at IS NULL AND topic='RiskCasesChanged';
        CREATE INDEX runtime_recent_claims ON runtime_jobs(claimed_at) WHERE claimed_at IS NOT NULL;
        CREATE INDEX runtime_aged_jobs ON runtime_jobs(available_at,id) WHERE state='queued';
        CREATE INDEX runtime_priority_jobs ON runtime_jobs(priority DESC,available_at,id) WHERE state='queued';
        CREATE INDEX risk_cases_by_key ON remediation_cases(vulnerability_key);
        CREATE TABLE risk_projection (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            built_revision bigint NOT NULL, dimension_revision bigint NOT NULL,
            model text NOT NULL, result jsonb NOT NULL,
            built_at timestamptz NOT NULL, valid_until timestamptz,
            mode text NOT NULL CHECK (mode IN ('full','incremental'))
        );
        CREATE TABLE risk_projection_keys (
            vulnerability_key text PRIMARY KEY, urgent bigint NOT NULL, high bigint NOT NULL,
            medium bigint NOT NULL, low bigint NOT NULL, valid_until timestamptz
        );
        CREATE INDEX risk_expiry ON risk_projection_keys(valid_until) WHERE valid_until IS NOT NULL;

        CREATE FUNCTION record_risk_change() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE keys text[];
        BEGIN
            IF TG_OP='TRUNCATE' THEN
                DELETE FROM risk_projection;
                RETURN NULL;
            END IF;
            IF TG_OP='UPDATE' THEN
                SELECT array_agg(vulnerability_key) INTO keys FROM (
                    SELECT DISTINCT vulnerability_key FROM (
                        SELECT vulnerability_key FROM before_rows
                        UNION ALL SELECT vulnerability_key FROM after_rows
                    ) changed LIMIT 257
                ) k;
            ELSE
                SELECT array_agg(vulnerability_key) INTO keys FROM (
                    SELECT DISTINCT vulnerability_key FROM changed_rows LIMIT 257
                ) k;
            END IF;
            IF keys IS NOT NULL THEN
                INSERT INTO runtime_outbox(topic,asset_id,changed_keys)
                VALUES ('RiskCasesChanged','',CASE WHEN cardinality(keys)<=256 THEN keys END);
            END IF;
            RETURN NULL;
        END $$;
        CREATE TRIGGER risk_insert AFTER INSERT ON remediation_cases
            REFERENCING NEW TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION record_risk_change();
        CREATE TRIGGER risk_delete AFTER DELETE ON remediation_cases
            REFERENCING OLD TABLE AS changed_rows FOR EACH STATEMENT EXECUTE FUNCTION record_risk_change();
        CREATE TRIGGER risk_update AFTER UPDATE ON remediation_cases
            REFERENCING OLD TABLE AS before_rows NEW TABLE AS after_rows
            FOR EACH STATEMENT EXECUTE FUNCTION record_risk_change();
        CREATE TRIGGER risk_truncate AFTER TRUNCATE ON remediation_cases
            FOR EACH STATEMENT EXECUTE FUNCTION record_risk_change();
    """)


def downgrade() -> None:
    op.execute("""
        DROP TRIGGER risk_truncate ON remediation_cases;
        DROP TRIGGER risk_update ON remediation_cases;
        DROP TRIGGER risk_delete ON remediation_cases;
        DROP TRIGGER risk_insert ON remediation_cases;
        DROP FUNCTION record_risk_change();
        DROP TABLE risk_projection, risk_projection_keys;
        DROP INDEX risk_cases_by_key;
        DROP INDEX runtime_pending_risk;
        DROP INDEX runtime_recent_claims;
        DROP INDEX runtime_aged_jobs;
        DROP INDEX runtime_priority_jobs;
        ALTER TABLE runtime_outbox DROP COLUMN changed_keys, DROP COLUMN payload_version;
        ALTER TABLE runtime_nodes DROP COLUMN metrics;
        ALTER TABLE runtime_jobs DROP COLUMN claimed_at, DROP COLUMN queued_at, DROP COLUMN payload_version;
    """)
