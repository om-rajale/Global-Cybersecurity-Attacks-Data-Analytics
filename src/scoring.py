"""
Risk scoring + triage engine.

Converts every raw event into a single 0-1 composite risk score, then
assigns it to a triage queue (P1-P4) - the same pattern used in SOC /
customer-support "case disposition" systems: score, rank, route.

The weights are explicit and documented so the logic is explainable -
no black box between the data and the queue.
"""

from __future__ import annotations

import pandas as pd

WEIGHTS = {
    "severity":     0.35,   # analyst-assigned severity (Low/Med/High -> 0/0.5/1)
    "anomaly":      0.30,   # model anomaly score from the IDS (0-100 -> 0-1)
    "ioc":          0.15,   # confirmed indicator of compromise
    "alert":        0.10,   # monitoring alert fired
    "not_blocked":  0.10,   # event was NOT blocked (Logged/Ignored = residual risk)
}

QUEUE_BOUNDS = [
    ("P1 - Immediate response", 0.75),
    ("P2 - Same-day review",    0.60),
    ("P3 - Scheduled review",   0.40),
    ("P4 - Log only",           0.00),
]


def score_events(df: pd.DataFrame) -> pd.DataFrame:
    """Append risk_score (0-1) and triage_queue columns."""
    out = df.copy()
    sev = (out["severity_rank"] - 1) / 2.0            # 1..3 -> 0..1
    anomaly = out["anomaly_score"].fillna(0) / 100.0
    ioc = out["ioc_detected"].astype(float)
    alert = out["alert_triggered"].astype(float)
    not_blocked = (out["action_taken"] != "Blocked").astype(float)

    out["risk_score"] = (
        WEIGHTS["severity"] * sev
        + WEIGHTS["anomaly"] * anomaly
        + WEIGHTS["ioc"] * ioc
        + WEIGHTS["alert"] * alert
        + WEIGHTS["not_blocked"] * not_blocked
    ).round(4)

    def queue(s: float) -> str:
        for name, bound in QUEUE_BOUNDS:
            if s >= bound:
                return name
        return QUEUE_BOUNDS[-1][0]

    out["triage_queue"] = out["risk_score"].apply(queue)
    return out


def queue_summary(scored: pd.DataFrame) -> pd.DataFrame:
    """Events, mean score and block-rate per triage queue."""
    g = scored.groupby("triage_queue").agg(
        events=("risk_score", "size"),
        avg_risk=("risk_score", "mean"),
        high_severity=("severity", lambda s: (s == "High").sum()),
        blocked_pct=("action_taken", lambda s: 100 * (s == "Blocked").mean()),
    ).reset_index()
    g["avg_risk"] = g["avg_risk"].round(3)
    g["blocked_pct"] = g["blocked_pct"].round(1)
    order = [q for q, _ in QUEUE_BOUNDS]
    g["_o"] = g["triage_queue"].apply(order.index)
    return g.sort_values("_o").drop(columns="_o").reset_index(drop=True)
