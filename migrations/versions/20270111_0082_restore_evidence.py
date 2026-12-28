"""Keep generated passport columns usable under pg_restore's empty search path."""
from alembic import op

revision = "20270111_0082"
down_revision = "20270110_0081"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # The SQL functions call other functions in public. pg_dump schema-qualifies
    # column expressions, but it does not rewrite string-literal function bodies.
    for name in ("risk_exploit_source", "risk_exploit_state"):
        op.execute(f"ALTER FUNCTION public.{name}(text,text,text) SET search_path=pg_catalog,public,pg_temp")


def downgrade() -> None:
    for name in ("risk_exploit_source", "risk_exploit_state"):
        op.execute(f"ALTER FUNCTION public.{name}(text,text,text) RESET search_path")
