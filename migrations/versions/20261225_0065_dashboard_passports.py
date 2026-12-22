"""Keep both sides of passport changes until the dashboard worker resolves dependencies."""

from alembic import op

revision = "20261225_0065"
down_revision = "20261224_0064"
branch_labels = None
depends_on = None


def _triggers(targeted: bool) -> None:
    for action, rows in (("insert", "NEW"), ("delete", "OLD")):
        function = "dashboard_passport_delta()" if targeted else "mark_vulnerability_dashboard_dirty('affected')"
        op.execute(f"""
            CREATE OR REPLACE TRIGGER dashboard_{action} AFTER {action} ON vulnerability_passports
            REFERENCING {rows} TABLE AS affected FOR EACH STATEMENT EXECUTE FUNCTION {function}
        """)
    function = "dashboard_passport_delta" if targeted else "mark_vulnerability_dashboard_dirty"
    op.execute(f"""
        CREATE OR REPLACE TRIGGER dashboard_passport_change AFTER UPDATE OF internal_id, name, severity, score
        ON vulnerability_passports FOR EACH ROW WHEN (
            (OLD.internal_id, OLD.name, OLD.severity, OLD.score)
            IS DISTINCT FROM (NEW.internal_id, NEW.name, NEW.severity, NEW.score)
        ) EXECUTE FUNCTION {function}()
    """)


def upgrade() -> None:
    # Empty ID keeps pre-existing invalidations, TRUNCATE and explicit rebuilds broad.
    op.execute("""
        ALTER TABLE vulnerability_dashboard_dirty
        DROP CONSTRAINT vulnerability_dashboard_dirty_pkey,
        ADD COLUMN passport_id text NOT NULL DEFAULT '',
        ADD PRIMARY KEY (writer, fixes_only, passport_id)
    """)
    op.execute("""
        CREATE FUNCTION dashboard_passport_delta() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP='UPDATE' THEN
                INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only,passport_id)
                VALUES (pg_current_xact_id(),false,OLD.internal_id),
                       (pg_current_xact_id(),false,NEW.internal_id) ON CONFLICT DO NOTHING;
                INSERT INTO vulnerability_dashboard_changes(passport_id)
                VALUES (OLD.internal_id),(NEW.internal_id) ON CONFLICT DO NOTHING;
            ELSIF EXISTS (SELECT FROM affected OFFSET 2048) THEN
                INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only)
                VALUES (pg_current_xact_id(),false) ON CONFLICT DO NOTHING;
                INSERT INTO vulnerability_dashboard_changes(rebuild) VALUES (true) ON CONFLICT DO NOTHING;
            ELSE
                INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only,passport_id)
                SELECT pg_current_xact_id(),false,internal_id FROM affected ON CONFLICT DO NOTHING;
                INSERT INTO vulnerability_dashboard_changes(passport_id)
                SELECT internal_id FROM affected ON CONFLICT DO NOTHING;
            END IF;
            RETURN NULL;
        END $$
    """)
    _triggers(True)
    op.execute("""
        CREATE OR REPLACE FUNCTION dashboard_fix_text() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_LEVEL='ROW' THEN
                INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only,passport_id)
                SELECT pg_current_xact_id(),true,id FROM (
                    SELECT OLD.internal_id AS id UNION SELECT NEW.internal_id
                ) ids
                ON CONFLICT (writer,fixes_only,passport_id) DO UPDATE SET text_only=false
                WHERE vulnerability_dashboard_dirty.text_only;
            ELSIF EXISTS (SELECT FROM vulnerability_dashboard_dirty
                          WHERE writer=pg_current_xact_id() AND fixes_only AND NOT text_only) THEN
                DELETE FROM vulnerability_dashboard_dirty
                WHERE writer=pg_current_xact_id() AND fixes_only AND text_only;
            ELSE
                INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only,text_only)
                VALUES (pg_current_xact_id(),true,true) ON CONFLICT DO NOTHING;
            END IF;
            RETURN NULL;
        END $$
    """)


def downgrade() -> None:
    _triggers(False)
    op.execute("DROP FUNCTION dashboard_passport_delta()")
    op.execute("""
        CREATE OR REPLACE FUNCTION dashboard_fix_text() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only,text_only)
            VALUES (pg_current_xact_id(),true,TG_LEVEL='STATEMENT')
            ON CONFLICT (writer,fixes_only) DO UPDATE SET text_only=false
            WHERE vulnerability_dashboard_dirty.text_only AND NOT excluded.text_only;
            RETURN NULL;
        END $$
    """)
    # Collapse pending IDs into a single full rebuild for the previous worker.
    op.execute("""
        WITH pending AS (DELETE FROM vulnerability_dashboard_dirty WHERE passport_id<>'' RETURNING 1)
        INSERT INTO vulnerability_dashboard_dirty(writer,fixes_only)
        SELECT pg_current_xact_id(),false WHERE EXISTS (SELECT FROM pending) ON CONFLICT DO NOTHING
    """)
    op.execute("""
        ALTER TABLE vulnerability_dashboard_dirty DROP CONSTRAINT vulnerability_dashboard_dirty_pkey,
        DROP COLUMN passport_id, ADD PRIMARY KEY (writer,fixes_only)
    """)
