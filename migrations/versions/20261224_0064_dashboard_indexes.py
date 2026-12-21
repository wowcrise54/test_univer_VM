"""Index dashboard host lookups and ranking, keeping one unique index per CTI key."""

from alembic import op
from sqlalchemy import text

revision = "20261224_0064"
down_revision = "20261223_0063"
branch_labels = None
depends_on = None

_POPULATION = {
    "dashboard_population_asset_idx": "population_hosts (asset_id)",
    "dashboard_population_top_idx": (
        "population_hosts (origin, scope, finding_count DESC, "
        "high_risk_vulnerabilities DESC, unique_vulnerabilities DESC, asset_id)"
    ),
}
_DUPLICATES = {
    "dashboard_delta_hosts": "hosts (asset_id)",
    "dashboard_delta_selectors": "selectors (selector)",
}


def _replace(create: dict[str, str], drop: dict[str, str], *, unique: bool) -> None:
    # Concurrent DDL commits separately. A cancelled build may leave an invalid
    # index that CREATE IF NOT EXISTS would silently skip on the next attempt.
    with op.get_context().autocommit_block():
        for name, target in create.items():
            invalid = op.get_bind().scalar(
                text("SELECT NOT indisvalid FROM pg_index WHERE indexrelid = to_regclass(:name)"),
                {"name": name},
            )
            if invalid:
                op.execute(f"DROP INDEX CONCURRENTLY {name}")
            kind = "UNIQUE " if unique else ""
            op.execute(
                f"CREATE {kind}INDEX CONCURRENTLY IF NOT EXISTS {name} "
                f"ON vulnerability_dashboard_{target}"
            )
        for name in drop:
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {name}")


def upgrade() -> None:
    _replace(_POPULATION, _DUPLICATES, unique=False)


def downgrade() -> None:
    _replace(_DUPLICATES, _POPULATION, unique=True)
