"""SQL shared by on-demand risk queries and the background projection."""

MODEL_VERSION = "local-risk-v2"


def _risk_sql(alias: str = "x") -> str:
    return f"""LEAST(100, GREATEST(0,
      CASE c.severity WHEN 'critical' THEN 40 WHEN 'high' THEN 30 WHEN 'medium' THEN 20 WHEN 'low' THEN 10 ELSE 5 END
      + LEAST(10, COALESCE(c.cvss_score,0))
      + CASE COALESCE({alias}.criticality,'medium') WHEN 'critical' THEN 20 WHEN 'high' THEN 14 WHEN 'medium' THEN 8 ELSE 3 END
      + CASE COALESCE({alias}.exposure,'internal') WHEN 'external' THEN 15 WHEN 'internal' THEN 7 ELSE 2 END
      + CASE WHEN c.status IN ('open','in_progress') AND c.due_at<NOW() THEN 10 ELSE 0 END
      + CASE WHEN c.first_seen_at<NOW()-INTERVAL '90 days' THEN 5 WHEN c.first_seen_at<NOW()-INTERVAL '30 days' THEN 3 ELSE 0 END
      + CASE WHEN vp.exploitation_evidence THEN 5 ELSE 0 END
      + LEAST(5,COALESCE(spread.n,0)-1)
    ))::integer"""


# Count and page must evaluate the same score, including host spread.
def queue_source(*, restricted: bool = False) -> str:
    scope = "WHERE vulnerability_key=ANY(%s::text[])" if restricted else ""
    return f"""FROM remediation_cases c
    JOIN asset_cards card ON card.asset_id=c.asset_id
    LEFT JOIN asset_contexts x ON x.asset_id=c.asset_id
    LEFT JOIN vulnerability_passports vp ON vp.internal_id=c.passport_internal_id
    LEFT JOIN (SELECT vulnerability_key,COUNT(*) n FROM remediation_cases {scope} GROUP BY vulnerability_key) spread
      ON spread.vulnerability_key=c.vulnerability_key"""


RISK_COUNTS = """COUNT(*) FILTER (WHERE risk_score >= 80) AS urgent,
    COUNT(*) FILTER (WHERE risk_score >= 60 AND risk_score < 80) AS high,
    COUNT(*) FILTER (WHERE risk_score >= 35 AND risk_score < 60) AS medium,
    COUNT(*) FILTER (WHERE risk_score < 35) AS low"""
