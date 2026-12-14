"""Sanity tests for the ETL, scoring, dedup and SQL-guard logic.

Run:  pytest -q
"""

import pandas as pd
import pytest

from src import db, etl, quality, scoring


@pytest.fixture(scope="module")
def clean():
    return etl.run_pipeline("cybersecurity_attacks.csv")


def test_etl_schema(clean):
    expected = {"timestamp", "src_ip", "dst_ip", "attack_type", "severity",
                "anomaly_score", "severity_rank", "ioc_detected",
                "alert_triggered", "month", "hour"}
    assert expected.issubset(clean.columns)
    assert clean["timestamp"].notna().all()
    assert clean["anomaly_score"].between(0, 100).all()
    assert set(clean["severity"].unique()) <= {"Low", "Medium", "High"}


def test_risk_scores_bounded(clean):
    scored = scoring.score_events(clean.head(2000))
    assert scored["risk_score"].between(0, 1).all()
    assert scored["triage_queue"].notna().all()


def test_near_duplicates_catch_injected_pair():
    base = pd.Timestamp("2023-01-01 10:00:00")
    toy = pd.DataFrame({
        "timestamp": [base, base + pd.Timedelta(minutes=5),
                      base + pd.Timedelta(days=3)],
        "src_ip": ["1.1.1.1", "1.1.1.1", "1.1.1.1"],
        "attack_type": ["DDoS", "DDoS", "DDoS"],
        "severity": ["High", "High", "Low"],
        "action_taken": ["Logged", "Logged", "Blocked"],
        "anomaly_score": [90.0, 91.0, 10.0],
    })
    hits = quality.near_duplicates(toy, ["src_ip", "attack_type"], window_minutes=60)
    # the 5-minute repeat is flagged; the 3-days-later event is not a duplicate
    assert (hits["dup_rank"] > 1).sum() >= 1
    stats = quality.dedup_stats(toy, hits)
    assert stats["suspected_duplicates"] >= 1


def test_sql_guard_blocks_writes(tmp_path, clean):
    path = str(tmp_path / "t.db")
    db.build_database(clean.head(500), path)
    assert len(db.run_query("SELECT COUNT(*) AS n FROM events", path)) == 1
    for bad in ("DELETE FROM events", "DROP TABLE events",
                "SELECT 1; DROP TABLE events"):
        with pytest.raises(ValueError):
            db.run_query(bad, path)
