"""PostgreSQL session admission shared by all MP VM application processes."""
from os import getenv
from typing import Any

import psycopg

from ..persistence import connection

SLOT_NAMESPACE = 134783319


def reserve(conn: psycopg.Connection[Any], limit: int) -> None:
    """Reserve one slot until physical disconnect, including idle pool members.

    Start at a different slot per backend. LIMIT applies to the lazy series,
    without sorting or acquiring speculative locks on the rest of the slots.
    """
    if limit <= 0:
        return
    with conn.transaction():
        slot = conn.execute("""
            WITH capacity AS (
                SELECT least(%s, current_setting('max_connections')::int
                    - current_setting('superuser_reserved_connections')::int
                    - coalesce(current_setting('reserved_connections',true)::int,0) - 5) AS n
            )
            SELECT 1 FROM capacity CROSS JOIN LATERAL generate_series(0,n-1) i
            WHERE pg_try_advisory_lock(%s::integer,mod(i + pg_backend_pid(), n))
            LIMIT 1
        """, (limit, SLOT_NAMESPACE)).fetchone()
        if slot is None:
            raise connection.BudgetFull("Shared database connection budget exhausted")


def admit(conn: psycopg.Connection[Any]) -> None:
    reserve(conn, int(getenv("MPVM_DATABASE_CONNECTION_BUDGET", "0")))


def install() -> None:
    connection.configure_admission(admit)
