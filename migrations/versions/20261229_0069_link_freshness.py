"""Share the latest complete reconciliation timestamp across an asset's links."""

from alembic import op

revision = "20261229_0069"
down_revision = "20261228_0068"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # CACHE 1 preserves allocation order across pooled sessions. Existing
    # rows get a constant default without rewriting the link table.
    op.execute("CREATE SEQUENCE passport_link_revision CACHE 1")
    op.execute("""
        ALTER TABLE asset_card_vulnerability_passports
        ADD COLUMN link_revision bigint NOT NULL DEFAULT 0
    """)
    op.execute("""
        ALTER TABLE asset_card_vulnerability_passports
        ALTER COLUMN link_revision SET DEFAULT nextval('passport_link_revision')
    """)
    op.execute("""
        CREATE TABLE asset_passport_refresh (
            asset_id text PRIMARY KEY REFERENCES asset_cards(asset_id) ON DELETE CASCADE,
            revision bigint NOT NULL DEFAULT nextval('passport_link_revision'),
            linked_at text NOT NULL
        ) WITH (fillfactor=80)
    """)
    op.execute("""
        CREATE VIEW effective_passport_links AS
        SELECT l.asset_vulnerability_id, l.passport_internal_id, l.match_method,
               f.asset_id, f.cve_name, f.name AS vulnerability_name, f.vulnerability_instance_id,
               CASE WHEN r.revision > l.link_revision THEN r.linked_at ELSE l.linked_at END AS linked_at
        FROM asset_card_vulnerability_passports l
        JOIN asset_card_vulnerabilities f ON f.id=l.asset_vulnerability_id
        LEFT JOIN asset_passport_refresh r ON r.asset_id=f.asset_id
    """)


def downgrade() -> None:
    op.execute("""
        UPDATE asset_card_vulnerability_passports l SET linked_at=r.linked_at
        FROM asset_card_vulnerabilities f JOIN asset_passport_refresh r USING(asset_id)
        WHERE f.id=l.asset_vulnerability_id AND r.revision > l.link_revision
          AND l.linked_at IS DISTINCT FROM r.linked_at
    """)
    op.execute("DROP VIEW effective_passport_links")
    op.execute("DROP TABLE asset_passport_refresh")
    op.execute("ALTER TABLE asset_card_vulnerability_passports DROP COLUMN link_revision")
    op.execute("DROP SEQUENCE passport_link_revision")
