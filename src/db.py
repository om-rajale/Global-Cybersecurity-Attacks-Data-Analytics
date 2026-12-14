"""
SQLite layer: persists the cleaned events table and runs guarded,
read-only SQL against it.

The database file (cyberlens.db) is rebuilt automatically whenever the
CSV is newer than the DB, so `streamlit run app.py` always just works.
"""

from __future__ import annotations

import os
import re
import sqlite3

import pandas as pd

DB_PATH = "cyberlens.db"
TABLE = "events"

# Only read-only statements are allowed through the SQL Lab.
_READONLY = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)
_FORBIDDEN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|VACUUM)\b",
    re.IGNORECASE,
)
MAX_ROWS = 5000


def build_database(df: pd.DataFrame, db_path: str = DB_PATH) -> str:
    """Write the cleaned frame into SQLite with useful indexes."""
    with sqlite3.connect(db_path) as con:
        out = df.copy()
        out["timestamp"] = out["timestamp"].astype(str)
        out.to_sql(TABLE, con, if_exists="replace", index=False)
        cur = con.cursor()
        for col in ("attack_type", "severity", "src_ip", "month", "network_segment"):
            cur.execute(f"CREATE INDEX IF NOT EXISTS idx_{col} ON {TABLE}({col})")
        con.commit()
    return db_path


def ensure_database(df: pd.DataFrame,
                    csv_path: str = "cybersecurity_attacks.csv",
                    db_path: str = DB_PATH) -> str:
    """Rebuild the DB if missing or older than the source CSV."""
    stale = (
        not os.path.exists(db_path)
        or (os.path.exists(csv_path)
            and os.path.getmtime(db_path) < os.path.getmtime(csv_path))
    )
    if stale:
        build_database(df, db_path)
    return db_path


def run_query(sql: str, db_path: str = DB_PATH) -> pd.DataFrame:
    """Execute a guarded, read-only query. Raises ValueError otherwise."""
    if not _READONLY.match(sql):
        raise ValueError("Only SELECT / WITH queries are allowed in the SQL Lab.")
    if _FORBIDDEN.search(sql):
        raise ValueError("Write/DDL statements are blocked: the SQL Lab is read-only.")
    if ";" in sql.strip().rstrip(";"):
        raise ValueError("Multiple statements are not allowed.")
    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as con:
        return pd.read_sql_query(sql, con).head(MAX_ROWS)
