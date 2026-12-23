"""Persist the evidence for passport links; repair the OS projection, not the links."""

from alembic import op
from sqlalchemy import text

from app.persistence import passport_cve_schema, passport_platform

revision = "20261231_0071"
down_revision = "20261230_0070"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Keyset batches keep the per-statement timeout even on a large catalog
    # with holes in the sequence. Do this before locking the link table.
    conn = op.get_bind()
    conn.execute(text("SET LOCAL jit=off"))
    op.execute(passport_platform.SYNC_SQL)
    start = conn.scalar(text("SELECT min(id) FROM vulnerability_passports"))
    while start is not None:
        last = conn.scalar(text("""
            SELECT max(id) FROM (
                SELECT id FROM vulnerability_passports WHERE id >= :start_id ORDER BY id LIMIT 25000
            ) batch
        """), {"start_id": start})
        if last is None:
            break
        conn.execute(text(passport_platform.REFRESH_SQL), {"start_id": start, "end_id": last + 1})
        start = last + 1
    op.execute("""
        ALTER TABLE asset_card_vulnerability_passports
        ADD COLUMN match_confidence text CHECK (match_confidence IN ('high', 'medium', 'low')),
        ADD COLUMN version_status text CHECK (version_status IN ('confirmed', 'release', 'unknown')),
        ADD COLUMN inferred_cve text
    """)
    op.execute("""
        CREATE INDEX ix_passport_bdu ON vulnerability_passports
            ((substring(upper(external_id) FROM 'BDU[_: -]([0-9]{4}-[0-9]+)')))
        WHERE external_id IS NOT NULL AND upper(external_id) LIKE '%BDU%'
    """)
    op.execute("""
        CREATE INDEX ix_finding_passport_kb ON asset_card_vulnerabilities
            ((vulnerability_json::jsonb->>'vulnerability_kb'))
        WHERE vulnerability_json::jsonb ? 'vulnerability_kb'
    """)
    op.execute("""
        CREATE INDEX ix_finding_no_cve ON asset_card_vulnerabilities(id)
        WHERE nullif(trim(cve_name),'') IS NULL
    """)


def downgrade() -> None:
    op.execute("DROP INDEX ix_finding_no_cve")
    op.execute("DROP INDEX ix_finding_passport_kb")
    op.execute("DROP INDEX ix_passport_bdu")
    op.execute(passport_cve_schema.FUNCTION_SQL[0])
    op.execute(passport_cve_schema.BACKFILL_SQL[1])
    op.execute("""
        ALTER TABLE asset_card_vulnerability_passports
        DROP COLUMN inferred_cve, DROP COLUMN version_status, DROP COLUMN match_confidence
    """)
