"""Persist per-card input versions, a resumable audit and independent risk inputs."""
from alembic import op

revision = "20270112_0083"
down_revision = "20270111_0082"
branch_labels = None
depends_on = None

# Only join membership, context weights and positive evidence affect the score.
# Row triggers with WHEN avoid invalidating the model on an empty upsert.
RISK_INPUTS = {
    "asset_cards": ("true", "true", "OLD.asset_id IS DISTINCT FROM NEW.asset_id"),
    "asset_contexts": (
        "true", "true",
        "(OLD.asset_id, OLD.criticality, OLD.exposure) IS DISTINCT FROM "
        "(NEW.asset_id, NEW.criticality, NEW.exposure)",
    ),
    "vulnerability_passports": (
        "NEW.exploitation_evidence IS TRUE", "OLD.exploitation_evidence IS TRUE",
        "(OLD.exploitation_evidence IS TRUE) IS DISTINCT FROM (NEW.exploitation_evidence IS TRUE) "
        "OR (OLD.exploitation_evidence AND OLD.internal_id IS DISTINCT FROM NEW.internal_id)",
    ),
}


def upgrade() -> None:
    op.execute("""
        CREATE TABLE asset_card_save_state (
            asset_id text PRIMARY KEY REFERENCES asset_cards(asset_id) ON DELETE CASCADE,
            saved_at text NOT NULL, signatures jsonb NOT NULL, sizes jsonb NOT NULL
        );
        CREATE TABLE passport_link_progress (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            phase text NOT NULL CHECK (phase IN ('repair','review')),
            after_id bigint NOT NULL, resume_at timestamptz NOT NULL,
            version bigint NOT NULL
        );
        ALTER TABLE snapshot_revisions ADD COLUMN risk_inputs bigint NOT NULL DEFAULT 0,
            ADD COLUMN matching_inputs bigint NOT NULL DEFAULT 0,
            ADD COLUMN matching_catalog bigint NOT NULL DEFAULT 0,
            ADD COLUMN risk_cases bigint NOT NULL DEFAULT 0;
        CREATE FUNCTION touch_card_input() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE
            scope text := TG_ARGV[0];
            flag text := 'mpvm.touched_' || scope;
        BEGIN
            IF current_setting(flag,true)='yes' THEN RETURN NULL; END IF;
            PERFORM set_config(flag,'yes',true);
            INSERT INTO snapshot_revisions(slot,risk_inputs,matching_inputs,matching_catalog,risk_cases)
            VALUES ((txid_current()%128)::integer,(scope='risk_inputs')::int,(scope='matching_inputs')::int,
                    (scope='matching_catalog')::int,(scope='risk_cases')::int)
            ON CONFLICT(slot) DO UPDATE SET
                risk_inputs=snapshot_revisions.risk_inputs+EXCLUDED.risk_inputs,
                matching_inputs=snapshot_revisions.matching_inputs+EXCLUDED.matching_inputs,
                matching_catalog=snapshot_revisions.matching_catalog+EXCLUDED.matching_catalog,
                risk_cases=snapshot_revisions.risk_cases+EXCLUDED.risk_cases;
            RETURN NULL;
        END $$;
        -- Inventory reconciliation also updates timestamps and versions.
        -- Compare only actual scoring inputs, retaining old and new spread keys.
        CREATE FUNCTION record_effective_risk_update() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE keys text[];
        BEGIN
            SELECT array_agg(k) INTO keys FROM (
                SELECT DISTINCT k FROM before_rows b FULL JOIN after_rows a USING (case_id)
                CROSS JOIN LATERAL (VALUES (b.vulnerability_key), (a.vulnerability_key)) v(k)
                WHERE k IS NOT NULL AND (
                    b.asset_id,b.vulnerability_key,b.severity,b.cvss_score,b.passport_internal_id,
                    b.status,b.due_at,b.first_seen_at
                ) IS DISTINCT FROM (
                    a.asset_id,a.vulnerability_key,a.severity,a.cvss_score,a.passport_internal_id,
                    a.status,a.due_at,a.first_seen_at
                ) LIMIT 257
            ) changed;
            IF keys IS NOT NULL THEN
                INSERT INTO runtime_outbox(topic,asset_id,changed_keys)
                VALUES ('RiskCasesChanged','',CASE WHEN cardinality(keys)<=256 THEN keys END);
            END IF;
            RETURN NULL;
        END $$;
        DROP TRIGGER risk_update ON remediation_cases;
        CREATE TRIGGER risk_update AFTER UPDATE ON remediation_cases
            REFERENCING OLD TABLE AS before_rows NEW TABLE AS after_rows
            FOR EACH STATEMENT EXECUTE FUNCTION record_effective_risk_update();
        CREATE TRIGGER risk_case_revision AFTER INSERT ON runtime_outbox
            FOR EACH ROW WHEN (NEW.topic='RiskCasesChanged') EXECUTE FUNCTION touch_card_input('risk_cases');
        CREATE TRIGGER risk_policy_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE ON remediation_sla_policy
            FOR EACH STATEMENT EXECUTE FUNCTION touch_card_input('risk_inputs');
        -- The old counters use a different revision space.
        DELETE FROM risk_projection;
    """)
    for table, conditions in RISK_INPUTS.items():
        for event, condition in zip(("insert", "delete", "update"), conditions, strict=True):
            op.execute(f"""CREATE TRIGGER risk_input_{event} AFTER {event} ON {table}
                FOR EACH ROW WHEN ({condition}) EXECUTE FUNCTION touch_card_input('risk_inputs')""")
        op.execute(f"""CREATE TRIGGER risk_input_truncate AFTER TRUNCATE ON {table}
            FOR EACH STATEMENT EXECUTE FUNCTION touch_card_input('risk_inputs')""")
    # CVE aliases can be edited independently from the passport document.
    op.execute("""CREATE TRIGGER passport_alias_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
        ON vulnerability_passport_cves FOR EACH STATEMENT EXECUTE FUNCTION touch_card_input('matching_catalog');
        CREATE TRIGGER passport_truncate_revision AFTER TRUNCATE ON vulnerability_passports
            FOR EACH STATEMENT EXECUTE FUNCTION touch_card_input('matching_catalog')""")
    for table in ("asset_card_vulnerabilities", "asset_card_vulnerability_groups"):
        op.execute(f"""CREATE TRIGGER match_evidence_revision AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE
            ON {table} FOR EACH STATEMENT EXECUTE FUNCTION touch_card_input('matching_inputs')""")


def downgrade() -> None:
    for table in ("asset_card_vulnerabilities", "asset_card_vulnerability_groups"):
        op.execute(f"DROP TRIGGER match_evidence_revision ON {table}")
    op.execute("DROP TRIGGER passport_alias_revision ON vulnerability_passport_cves")
    for table in RISK_INPUTS:
        for event in ("insert", "delete", "update", "truncate"):
            op.execute(f"DROP TRIGGER risk_input_{event} ON {table}")
    op.execute("""
        DELETE FROM risk_projection;
        DROP TRIGGER passport_truncate_revision ON vulnerability_passports;
        DROP TRIGGER risk_policy_revision ON remediation_sla_policy;
        DROP TRIGGER risk_case_revision ON runtime_outbox;
        DROP TRIGGER risk_update ON remediation_cases;
        CREATE TRIGGER risk_update AFTER UPDATE ON remediation_cases
            REFERENCING OLD TABLE AS before_rows NEW TABLE AS after_rows
            FOR EACH STATEMENT EXECUTE FUNCTION record_risk_change();
        DROP FUNCTION record_effective_risk_update();
        DROP FUNCTION touch_card_input();
        ALTER TABLE snapshot_revisions DROP COLUMN risk_inputs, DROP COLUMN matching_inputs,
            DROP COLUMN matching_catalog, DROP COLUMN risk_cases;
        DROP TABLE passport_link_progress, asset_card_save_state;
    """)
