"""CAS checkpoint after each committed page. Replaying a page is idempotent."""
from ...persistence.connection import connect


class ConcurrentProgress(RuntimeError):
    pass


def load() -> tuple[str, int, int, float]:
    with connect() as conn:
        conn.execute("""
            INSERT INTO passport_link_progress(phase,after_id,resume_at,version)
            VALUES ('repair',0,now(),0) ON CONFLICT DO NOTHING
        """)
        row = conn.execute("""
            SELECT phase,after_id,version,greatest(0,extract(epoch FROM resume_at-clock_timestamp())) AS delay
            FROM passport_link_progress WHERE singleton
        """).fetchone()
        assert row
        return row["phase"], row["after_id"], row["version"], float(row["delay"])


def save(version: int, phase: str, after_id: int, delay: float) -> int:
    with connect() as conn:
        row = conn.execute("""
            UPDATE passport_link_progress SET phase=%s,after_id=%s,version=version+1,
                resume_at=clock_timestamp()+%s*interval '1 second'
            WHERE singleton AND version=%s RETURNING version
        """, (phase, after_id, delay, version)).fetchone()
        if not row:
            raise ConcurrentProgress()
        return int(row["version"])
