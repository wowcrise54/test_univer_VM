"""Maintain independent, unpublished Primary contributions across worker batches."""

from alembic import op

revision = "20261226_0066"
down_revision = "20261225_0065"
branch_labels = None
depends_on = None

_SEVERITIES = ("critical", "high", "medium", "low", "unknown")


def upgrade() -> None:
    # One array per statement and asset. Unlike the capped hints for filtered
    # pages, removed selectors cannot be recovered from current host rows.
    op.execute("CREATE TABLE primary_native_keys (asset_id text NOT NULL, selectors text[] NOT NULL)")
    op.execute("CREATE INDEX primary_native_asset ON primary_native_keys(asset_id)")
    for action, refs, tables in (
        ("insert", "NEW TABLE AS n", ("n",)),
        ("delete", "OLD TABLE AS o", ("o",)),
        ("update", "OLD TABLE AS o NEW TABLE AS n", ("o", "n")),
    ):
        source = " UNION ALL ".join(f"SELECT asset_id, selector FROM {t}" for t in tables)
        op.execute(f"""
            CREATE FUNCTION primary_native_{action}() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO primary_native_keys
                SELECT asset_id, array_agg(DISTINCT selector) FROM ({source}) changed
                WHERE selector IS NOT NULL GROUP BY asset_id;
                RETURN NULL;
            END $$
        """)
        op.execute(f"""
            CREATE TRIGGER primary_keys_{action} AFTER {action} ON asset_card_vulnerabilities
            REFERENCING {refs} FOR EACH STATEMENT EXECUTE FUNCTION primary_native_{action}()
        """)
    op.execute("""
        CREATE TABLE primary_shared (
            selector text, asset_id text, both_high boolean NOT NULL, PRIMARY KEY(selector, asset_id)
        )
    """)
    op.execute("CREATE INDEX primary_shared_asset ON primary_shared(asset_id)")
    op.execute("""
        CREATE TABLE primary_selectors (
            selector text PRIMARY KEY, affected_hosts bigint NOT NULL, findings bigint NOT NULL,
            severity_rank smallint NOT NULL, severity_ranks smallint[] NOT NULL, cves text[] NOT NULL
        )
    """)
    op.execute("CREATE INDEX primary_top ON primary_selectors(affected_hosts DESC, findings DESC, selector)")
    op.execute("CREATE TABLE primary_refs (cve text PRIMARY KEY, refs bigint NOT NULL CHECK (refs > 0))")
    fields = ", ".join(f"findings_{s} bigint NOT NULL" for s in _SEVERITIES)
    op.execute(f"""
        CREATE TABLE primary_cards (
            asset_id text PRIMARY KEY, last_seen text, truncated_groups bigint NOT NULL,
            finding_count bigint NOT NULL, unique_vulnerabilities bigint NOT NULL,
            high_risk_vulnerabilities bigint NOT NULL, severity_rank smallint, cvss_score numeric,
            sources text[] NOT NULL, {fields}
        )
    """)
    op.execute("CREATE INDEX primary_seen ON primary_cards(last_seen)")
    op.execute("""
        CREATE INDEX primary_top_hosts ON primary_cards(
            finding_count DESC, high_risk_vulnerabilities DESC, unique_vulnerabilities DESC, asset_id
        ) WHERE finding_count > 0
    """)
    breakdown = ", ".join(
        f"findings_{s} bigint NOT NULL, hosts_{s} bigint NOT NULL, selectors_{s} bigint NOT NULL"
        for s in _SEVERITIES
    )
    op.execute(f"""
        CREATE TABLE primary_totals (
            singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
            cards_total bigint NOT NULL, truncated_groups bigint NOT NULL, affected_hosts bigint NOT NULL,
            high_risk_hosts bigint NOT NULL, findings bigint NOT NULL, unique_vulnerabilities bigint NOT NULL,
            unrated_vulnerabilities bigint NOT NULL, unique_cves bigint NOT NULL, {breakdown}
        )
    """)
    op.execute("INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES(true) ON CONFLICT DO NOTHING")


def downgrade() -> None:
    for action in ("insert", "delete", "update"):
        op.execute(f"DROP TRIGGER primary_keys_{action} ON asset_card_vulnerabilities")
        op.execute(f"DROP FUNCTION primary_native_{action}()")
    op.execute("DROP TABLE primary_native_keys, primary_shared, primary_selectors, primary_refs, primary_cards, primary_totals")
