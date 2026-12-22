"""Durable background jobs and transactional inventory events."""

from alembic import op

revision = "20261214_0056"
down_revision = "20261213_0055"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE runtime_outbox (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            topic text NOT NULL,
            asset_id text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            dispatched_at timestamptz
        );
        CREATE INDEX runtime_pending ON runtime_outbox(id) WHERE dispatched_at IS NULL;
        CREATE TABLE runtime_jobs (
            id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            kind text NOT NULL,
            dedup_key text NOT NULL,
            payload jsonb NOT NULL,
            priority integer NOT NULL DEFAULT 0,
            depends_on bigint REFERENCES runtime_jobs(id) ON DELETE SET NULL,
            state text NOT NULL DEFAULT 'queued'
                CHECK (state IN ('queued','running','done','failed','cancelled')),
            available_at timestamptz NOT NULL DEFAULT now(),
            lease_until timestamptz,
            owner uuid,
            attempts integer NOT NULL DEFAULT 0,
            progress integer NOT NULL DEFAULT 0 CHECK(progress BETWEEN 0 AND 100),
            errors jsonb NOT NULL DEFAULT '[]',
            finished_at timestamptz,
            UNIQUE(kind, dedup_key)
        );
        CREATE INDEX runtime_ready ON runtime_jobs(kind, priority DESC, available_at, id)
            WHERE state='queued';
        CREATE INDEX runtime_leases ON runtime_jobs(lease_until) WHERE state='running';
        CREATE INDEX runtime_finished ON runtime_jobs(finished_at);
        CREATE INDEX runtime_active_assets ON runtime_jobs((payload->>'asset_id'))
            WHERE kind='assessment' AND state IN ('queued','running');
        CREATE INDEX runtime_dependencies ON runtime_jobs(depends_on) WHERE depends_on IS NOT NULL;
        CREATE INDEX runtime_dispatched ON runtime_outbox(dispatched_at);
    """)


def downgrade() -> None:
    op.execute("DROP TABLE runtime_jobs, runtime_outbox")
