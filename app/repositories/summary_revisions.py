"""Compact cache keys shared by readers and writers across API and worker processes."""
from typing import Literal

from ..persistence.connection import connect


def revision(scope: Literal["risk", "workflow", "findings"]) -> int:
    with connect() as conn:
        row = conn.execute("""
            SELECT coalesce(sum(CASE %s
                WHEN 'risk' THEN risk_cases + risk_inputs
                WHEN 'workflow' THEN coverage + remediation + workflow
                WHEN 'findings' THEN coverage + passports + findings
            END), 0) AS value FROM snapshot_revisions
        """, (scope,)).fetchone()
        assert row is not None
        return int(row["value"])
