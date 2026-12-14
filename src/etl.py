"""
ETL pipeline: raw CSV -> cleaned, validated, feature-engineered DataFrame.

Stages
------
1. extract()   - read the raw CSV
2. transform() - type coercion, flag derivation, feature engineering,
                 column pruning, snake_case renaming
3. validate()  - data-quality audit of the RAW file (fed to the
                 Data Quality tab, so issues are reported, not hidden)

Run standalone:  python -m src.etl
"""

from __future__ import annotations

import re

import numpy as np
import pandas as pd

RAW_CSV = "cybersecurity_attacks.csv"

# Columns that carry no analytical signal (free text / placeholder blobs).
# They are dropped AFTER being converted into useful boolean flags.
TEXT_BLOB_COLS = [
    "Payload Data",
    "User Information",
    "Device Information",
    "Proxy Information",
]

SEVERITY_ORDER = ["Low", "Medium", "High"]
SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3}

IP_PATTERN = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")


# --------------------------------------------------------------------------
# Extract
# --------------------------------------------------------------------------
def extract(csv_path: str = RAW_CSV) -> pd.DataFrame:
    """Read the raw Kaggle CSV."""
    return pd.read_csv(csv_path)


# --------------------------------------------------------------------------
# Transform
# --------------------------------------------------------------------------
def transform(raw: pd.DataFrame) -> pd.DataFrame:
    """Clean + feature-engineer the raw frame into the analytics schema."""
    df = raw.copy()

    # ---- type coercion -----------------------------------------------------
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], errors="coerce")
    df = df.dropna(subset=["Timestamp"]).sort_values("Timestamp")

    for col in ("Source Port", "Destination Port", "Packet Length"):
        df[col] = pd.to_numeric(df[col], errors="coerce")
    df["Anomaly Scores"] = pd.to_numeric(df["Anomaly Scores"], errors="coerce").clip(0, 100)

    # ---- flags from sparse columns (blank == event absent) -----------------
    df["ioc_detected"] = df["Malware Indicators"].notna()
    df["alert_triggered"] = df["Alerts/Warnings"].notna()
    df["firewall_logged"] = df["Firewall Logs"].notna()
    df["ids_alerted"] = df["IDS/IPS Alerts"].notna()

    # ---- geo split ---------------------------------------------------------
    geo = df["Geo-location Data"].fillna("Unknown, Unknown").str.split(",", n=1, expand=True)
    df["city"] = geo[0].str.strip()
    df["state"] = geo[1].str.strip() if geo.shape[1] > 1 else "Unknown"

    # ---- time features -----------------------------------------------------
    df["date"] = df["Timestamp"].dt.date.astype(str)
    df["year"] = df["Timestamp"].dt.year
    df["month"] = df["Timestamp"].dt.to_period("M").astype(str)
    df["hour"] = df["Timestamp"].dt.hour
    df["weekday"] = df["Timestamp"].dt.day_name()
    df["is_weekend"] = df["Timestamp"].dt.dayofweek >= 5

    # ---- port + packet features -------------------------------------------
    df["dst_port_class"] = pd.cut(
        df["Destination Port"],
        bins=[-1, 1023, 49151, 65535],
        labels=["Well-known (0-1023)", "Registered (1024-49151)", "Dynamic (49152+)"],
    ).astype(str)
    df["packet_size_bucket"] = pd.cut(
        df["Packet Length"],
        bins=[-1, 500, 1000, np.inf],
        labels=["Small (<500B)", "Medium (500-1000B)", "Large (>1000B)"],
    ).astype(str)

    # ---- severity as ordered numeric ---------------------------------------
    df["severity_rank"] = df["Severity Level"].map(SEVERITY_RANK)

    # ---- prune + rename -----------------------------------------------------
    df = df.drop(columns=[c for c in TEXT_BLOB_COLS if c in df.columns])
    df = df.drop(columns=["Malware Indicators", "Alerts/Warnings",
                          "Firewall Logs", "IDS/IPS Alerts", "Geo-location Data"])

    df = df.rename(columns={
        "Timestamp": "timestamp",
        "Source IP Address": "src_ip",
        "Destination IP Address": "dst_ip",
        "Source Port": "src_port",
        "Destination Port": "dst_port",
        "Protocol": "protocol",
        "Packet Length": "packet_length",
        "Packet Type": "packet_type",
        "Traffic Type": "traffic_type",
        "Anomaly Scores": "anomaly_score",
        "Attack Type": "attack_type",
        "Attack Signature": "attack_signature",
        "Action Taken": "action_taken",
        "Severity Level": "severity",
        "Network Segment": "network_segment",
        "Log Source": "log_source",
    })
    return df.reset_index(drop=True)


# --------------------------------------------------------------------------
# Validate (raw-file audit for the Data Quality tab)
# --------------------------------------------------------------------------
def validate(raw: pd.DataFrame) -> pd.DataFrame:
    """Column-level audit of the raw file: nulls, uniqueness, basic checks."""
    rows = []
    for col in raw.columns:
        s = raw[col]
        rows.append({
            "column": col,
            "dtype": str(s.dtype),
            "nulls": int(s.isna().sum()),
            "null_pct": round(100 * s.isna().mean(), 2),
            "unique": int(s.nunique()),
        })
    return pd.DataFrame(rows)


def validation_checks(raw: pd.DataFrame) -> pd.DataFrame:
    """Named integrity checks with pass/fail counts."""
    ts = pd.to_datetime(raw["Timestamp"], errors="coerce")
    checks = [
        ("Timestamp parses as datetime", int(ts.isna().sum()), "rows with unparseable timestamps"),
        ("No future-dated events", int((ts > pd.Timestamp.now()).sum()), "rows dated in the future"),
        ("Source IP matches IPv4 format", int((~raw["Source IP Address"].astype(str).str.match(IP_PATTERN)).sum()), "rows with malformed source IPs"),
        ("Destination IP matches IPv4 format", int((~raw["Destination IP Address"].astype(str).str.match(IP_PATTERN)).sum()), "rows with malformed destination IPs"),
        ("Anomaly score within 0-100", int((~pd.to_numeric(raw["Anomaly Scores"], errors="coerce").between(0, 100)).sum()), "rows out of range"),
        ("Destination port within 0-65535", int((~pd.to_numeric(raw["Destination Port"], errors="coerce").between(0, 65535)).sum()), "rows out of range"),
        ("Severity in {Low, Medium, High}", int((~raw["Severity Level"].isin(SEVERITY_ORDER)).sum()), "rows with unexpected severity"),
        ("Exact duplicate rows", int(raw.duplicated().sum()), "fully identical rows"),
    ]
    out = pd.DataFrame(checks, columns=["check", "violations", "meaning"])
    out["status"] = np.where(out["violations"] == 0, "PASS", "REVIEW")
    return out


def run_pipeline(csv_path: str = RAW_CSV) -> pd.DataFrame:
    """Convenience: extract + transform in one call."""
    return transform(extract(csv_path))


if __name__ == "__main__":
    frame = run_pipeline()
    print(f"ETL complete: {len(frame):,} rows, {frame.shape[1]} columns")
    print(frame.dtypes)
