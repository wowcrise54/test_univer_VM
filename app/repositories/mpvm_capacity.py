"""Short transactions only. A network call never holds a database connection."""
from uuid import UUID

from ..persistence.connection import connect


def acquire(endpoint: str, token: UUID, lane: str, ceiling: int, rotation: tuple[str, ...]) -> bool:
    with connect() as conn:
        conn.execute("""
            INSERT INTO mpvm_capacity(endpoint,capacity) VALUES (%s,%s)
            ON CONFLICT DO NOTHING
        """, (endpoint, ceiling))
        policy = conn.execute("""
            SELECT capacity,turn FROM mpvm_capacity WHERE endpoint=%s FOR UPDATE
        """, (endpoint,)).fetchone()
        assert policy is not None
        conn.execute("DELETE FROM mpvm_permits WHERE endpoint=%s AND expires_at<=clock_timestamp()", (endpoint,))
        conn.execute("""
            INSERT INTO mpvm_permits(id,endpoint,lane,expires_at)
            VALUES (%s,%s,%s,clock_timestamp()+interval '5 seconds')
            ON CONFLICT(id) DO UPDATE SET expires_at=excluded.expires_at
        """, (token, endpoint, lane))
        running = conn.execute("""
            SELECT count(*) AS n FROM mpvm_permits WHERE endpoint=%s AND running
        """, (endpoint,)).fetchone()
        assert running is not None
        if running["n"] >= min(ceiling, policy["capacity"]):
            return False
        waiting = conn.execute("""
            SELECT DISTINCT ON (lane) lane,id FROM mpvm_permits
            WHERE endpoint=%s AND NOT running ORDER BY lane,requested_at,id
        """, (endpoint,)).fetchall()
        heads = {row["lane"]: row["id"] for row in waiting}
        for offset in range(len(rotation)):
            turn = (policy["turn"] + offset) % len(rotation)
            if rotation[turn] not in heads:
                continue
            if heads[rotation[turn]] != token:
                return False
            conn.execute("""
                UPDATE mpvm_permits SET running=true,expires_at=clock_timestamp()+interval '90 seconds'
                WHERE id=%s
            """, (token,))
            conn.execute("UPDATE mpvm_capacity SET turn=%s WHERE endpoint=%s", ((turn+1) % len(rotation), endpoint))
            return True
        return False


def extend(token: UUID) -> bool:
    with connect() as conn:
        return bool(conn.execute("""
            UPDATE mpvm_permits SET expires_at=clock_timestamp()+interval '90 seconds'
            WHERE id=%s AND running AND expires_at>clock_timestamp()
        """, (token,)).rowcount)


def release(endpoint: str, token: UUID, ceiling: int, feedback: int = 0) -> None:
    with connect() as conn:
        conn.execute("SELECT endpoint FROM mpvm_capacity WHERE endpoint=%s FOR UPDATE", (endpoint,))
        row = conn.execute("""
            DELETE FROM mpvm_permits WHERE endpoint=%s AND id=%s RETURNING running
        """, (endpoint, token)).fetchone()
        if not row or not row["running"] or not feedback:
            return
        conn.execute("""
            UPDATE mpvm_capacity SET capacity=CASE WHEN %s<0 THEN greatest(1,least(capacity,%s)/2)
                ELSE least(%s,capacity+1) END, changed_at=clock_timestamp()
            WHERE endpoint=%s AND (%s<0 OR capacity<%s)
              AND changed_at<=clock_timestamp()-%s*interval '1 second'
        """, (feedback, ceiling, ceiling, endpoint, feedback, ceiling, 5 if feedback < 0 else 30))
