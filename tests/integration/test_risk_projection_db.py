from threading import Event

import pytest

from app.persistence.connection import connect
from app.repositories import risk_projection
from app.repositories.risk import RiskRepository
from app.services.job_runtime import work_once

pytest_plugins = ["tests.integration.test_risk_management_db"]


def test_background_build_matches_live_query_and_catches_cross_host_spread(risk_data):
    repository = RiskRepository()
    assert risk_projection.read() is None
    with connect() as conn:
        risk_projection.schedule(conn)
        risk_projection.schedule(conn)
    assert work_once(Event(), kinds=["risk_projection"])
    assert not work_once(Event(), kinds=["risk_projection"])
    assert risk_projection.read() == repository.compute_summary()
    with connect() as conn:
        conn.execute("UPDATE remediation_cases SET vulnerability_key='moved' WHERE case_id='case-high'")
        conn.execute("DELETE FROM remediation_cases WHERE case_id='case-low'")
    assert risk_projection.read() is None
    assert repository.summary() == repository.compute_summary()
    assert risk_projection.refresh(Event()) == "incremental"
    assert risk_projection.read() == repository.compute_summary()
    assert risk_projection.refresh(Event()) == "current"
    with connect() as conn:
        assert not conn.execute("SELECT FROM runtime_outbox WHERE topic='RiskCasesChanged' AND dispatched_at IS NULL").fetchone()
        assert {r["vulnerability_key"] for r in conn.execute("SELECT * FROM risk_projection_keys")} == {"shared", "moved"}
    risk_data.set_contexts(["asset-a"], {"exposure": "external"}, "operator")
    assert risk_projection.read() is None
    assert risk_projection.refresh(Event()) == "full"
    assert risk_projection.read() == repository.compute_summary()


def test_metadata_is_current_and_repeated_case_events_are_incremental(risk_data):
    risk_projection.refresh(Event(), force=True)
    with connect() as conn:
        conn.execute("UPDATE asset_cards SET last_seen=last_seen, stats_json='{}' WHERE asset_id='asset-a'")
    assert risk_projection.refresh(Event()) == "current"
    with connect() as conn:
        conn.execute("UPDATE remediation_cases SET status='resolved' WHERE case_id='case-low'")
        conn.execute("""
            INSERT INTO runtime_outbox(topic,asset_id,changed_keys)
            SELECT 'RiskCasesChanged','',ARRAY['low-key'] FROM generate_series(1,270)
        """)
    assert risk_projection.refresh(Event()) == "incremental"
    incremental = risk_projection.read()
    assert risk_projection.refresh(Event(), force=True) == "full"
    assert incremental == risk_projection.read() == RiskRepository().compute_summary()
    with connect() as conn:
        conn.execute("DELETE FROM asset_cards WHERE asset_id='asset-a'")
    assert risk_projection.refresh(Event()) == "full"
    assert risk_projection.read() == RiskRepository().compute_summary()


def test_projection_cancellation_is_atomic_and_does_not_consume_a_write(risk_data, monkeypatch):
    risk_projection.refresh(Event())
    stop = Event()
    original = risk_projection._rebuild_keys

    def interrupt(conn, keys):
        original(conn, keys)
        stop.set()

    with connect() as conn:
        conn.execute("DELETE FROM remediation_cases WHERE case_id='case-low'")
    monkeypatch.setattr(risk_projection, "_rebuild_keys", interrupt)
    with pytest.raises(risk_projection.ProjectionInterrupted):
        risk_projection.refresh(stop)
    with connect() as conn:
        assert conn.execute("SELECT FROM risk_projection_keys WHERE vulnerability_key='low-key'").fetchone() is not None
        assert conn.execute("SELECT FROM runtime_outbox WHERE topic='RiskCasesChanged' AND dispatched_at IS NULL").fetchone() is not None
    assert risk_projection.read() is None


def test_concurrent_commit_is_not_acknowledged_by_old_snapshot(risk_data, monkeypatch):
    original = risk_projection._rebuild_keys

    def concurrent_write(conn, keys):
        original(conn, keys)
        with connect() as writer:
            writer.execute("UPDATE remediation_cases SET status='resolved' WHERE case_id='case-low'")

    with monkeypatch.context() as patch:
        patch.setattr(risk_projection, "_rebuild_keys", concurrent_write)
        risk_projection.refresh(Event())
    assert risk_projection.read() is None
    assert risk_projection.refresh(Event()) == "incremental"
    assert risk_projection.read() == RiskRepository().compute_summary()


def test_deadline_expires_projection_without_source_write_and_large_delta_rebuilds(risk_data):
    with connect() as conn:
        conn.execute("UPDATE remediation_cases SET due_at=now()+interval '1 hour' WHERE case_id='case-high'")
    risk_projection.refresh(Event())
    with connect() as conn:
        assert conn.execute("SELECT valid_until<now()+interval '2 hours' AS ok FROM risk_projection").fetchone()["ok"]
        conn.execute("UPDATE risk_projection SET valid_until=now()")
        conn.execute("UPDATE risk_projection_keys SET valid_until=now() WHERE vulnerability_key='shared'")
    assert risk_projection.read() is None
    assert risk_projection.refresh(Event()) == "incremental"
    with connect() as conn:
        conn.execute("""
            INSERT INTO remediation_cases(case_id,asset_id,vulnerability_key)
            SELECT 'new-' || n, 'asset-a', 'key-' || n FROM generate_series(1,270) n
        """)
    assert risk_projection.refresh(Event()) == "full"
    assert risk_projection.read() == RiskRepository().compute_summary()
