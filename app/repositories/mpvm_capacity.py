"""Short transactions only. A network call never holds a database connection."""
from uuid import UUID

from ..persistence.connection import connect


def acquire(endpoint: str, token: UUID, lane: str, ceiling: int, rotation: tuple[str, ...]) -> bool:
    with connect() as conn:
        # Serialize decisions per endpoint. Read permits in the next statement
        # so READ COMMITTED sees the previous lock holder's committed changes.
        policy = conn.execute("""
            SELECT capacity,turn FROM mpvm_capacity WHERE endpoint=%s FOR UPDATE
        """, (endpoint,)).fetchone()
        if policy is None:
            conn.execute("""
                INSERT INTO mpvm_capacity(endpoint,capacity) VALUES (%s,%s)
                ON CONFLICT DO NOTHING
            """, (endpoint, ceiling))
            policy = conn.execute("""
                SELECT capacity,turn FROM mpvm_capacity WHERE endpoint=%s FOR UPDATE
            """, (endpoint,)).fetchone()
            assert policy is not None

        occupancy = conn.execute("""
            SELECT count(*) FILTER (WHERE running) AS active,
                   bool_or(NOT running) AS queued,
                   min(expires_at) <= statement_timestamp() AS expired,
                   bool_or(id=%s AND NOT running AND expires_at > statement_timestamp()+interval '2 seconds') AS fresh
            FROM mpvm_permits WHERE endpoint=%s
        """, (token, endpoint)).fetchone()
        assert occupancy is not None
        limit = min(ceiling, policy["capacity"])
        active = occupancy["active"]
        if occupancy["expired"]:
            removed = conn.execute("""
                DELETE FROM mpvm_permits WHERE endpoint=%s AND expires_at<=clock_timestamp()
                RETURNING running
            """, (endpoint,)).fetchall()
            active -= sum(row["running"] for row in removed)

        if active < limit and not occupancy["queued"] and lane in rotation:
            # No waiters to bypass. Start in the running state, preserving
            # the same weighted rotation as a grant through the queue.
            start = policy["turn"] % len(rotation)
            turn = rotation.index(lane, start) if lane in rotation[start:] else rotation.index(lane)
            conn.execute("""
                WITH granted AS (
                    INSERT INTO mpvm_permits(id,endpoint,lane,running,expires_at)
                    VALUES (%s,%s,%s,true,clock_timestamp()+interval '90 seconds')
                    RETURNING endpoint
                )
                UPDATE mpvm_capacity SET turn=%s FROM granted
                WHERE mpvm_capacity.endpoint=granted.endpoint
            """, (token, endpoint, lane, (turn + 1) % len(rotation)))
            return True

        # Polling is more frequent than the 5s queue lease. Renew only near
        # expiry, leaving several retries even at the 500ms maximum backoff.
        if not occupancy["fresh"] or occupancy["expired"]:
            conn.execute("""
                INSERT INTO mpvm_permits(id,endpoint,lane,expires_at)
                VALUES (%s,%s,%s,clock_timestamp()+interval '5 seconds')
                ON CONFLICT(id) DO UPDATE SET expires_at=excluded.expires_at
            """, (token, endpoint, lane))
        if active >= limit:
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


def extend(token: UUID | list[UUID]) -> bool:
    tokens = [token] if isinstance(token, UUID) else token
    with connect() as conn:
        return bool(conn.execute("""
            UPDATE mpvm_permits SET expires_at=clock_timestamp()+interval '90 seconds'
            WHERE id=ANY(%s::uuid[]) AND running AND expires_at>clock_timestamp()
        """, (tokens,)).rowcount)


def release(endpoint: str, token: UUID, ceiling: int, feedback: int = 0) -> None:
    with connect() as conn:
        # Releasing a slot can only reduce occupancy. At the ceiling a
        # successful request cannot increase capacity, so it needs no policy
        # write or endpoint lock. A concurrent grant may conservatively wait.
        if feedback >= 0:
            removed = conn.execute("""
                DELETE FROM mpvm_permits WHERE endpoint=%s AND id=%s
                  AND (%s=0 OR EXISTS (
                      SELECT FROM mpvm_capacity WHERE endpoint=%s AND capacity>=%s
                  ))
            """, (endpoint, token, feedback, endpoint, ceiling)).rowcount
            if removed or not feedback:
                return

        # Feedback that can resize the limit takes the same locks as acquire.
        conn.execute("SELECT endpoint FROM mpvm_capacity WHERE endpoint=%s FOR UPDATE", (endpoint,))
        row = conn.execute("""
            DELETE FROM mpvm_permits WHERE endpoint=%s AND id=%s RETURNING running
        """, (endpoint, token)).fetchone()
        if not row or not row["running"]:
            return
        conn.execute("""
            UPDATE mpvm_capacity SET capacity=CASE WHEN %s<0 THEN greatest(1,least(capacity,%s)/2)
                ELSE least(%s,capacity+1) END, changed_at=clock_timestamp()
            WHERE endpoint=%s AND (%s<0 OR capacity<%s)
              AND changed_at<=clock_timestamp()-%s*interval '1 second'
        """, (feedback, ceiling, ceiling, endpoint, feedback, ceiling, 5 if feedback < 0 else 30))
