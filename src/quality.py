"""
Data-quality & duplicate-detection module.

- quality_score()    : one composite 0-100 score from the raw-file audit
- near_duplicates()  : configurable near-duplicate event detection -
                       events sharing a key (e.g. src_ip + attack_type)
                       within a time window, the way duplicate tickets /
                       re-fired alerts are caught in case-management systems.
"""

from __future__ import annotations

import pandas as pd


def quality_score(profile: pd.DataFrame, checks: pd.DataFrame, n_rows: int) -> float:
    """Composite score: completeness (60%) + integrity checks (40%)."""
    completeness = 1 - (profile["nulls"].sum() / max(profile.shape[0] * n_rows, 1))
    integrity = 1 - (checks["violations"].sum() / max(len(checks) * n_rows, 1))
    return round(100 * (0.6 * completeness + 0.4 * integrity), 1)


def near_duplicates(
    df: pd.DataFrame,
    keys: list[str],
    window_minutes: int = 60,
) -> pd.DataFrame:
    """
    Flag events that repeat the same key combination within the window.

    Returns the flagged rows with a `group_id`, `seconds_since_prev` and
    `dup_rank` (1 = original, >1 = suspected duplicate), so every match
    is reviewable instead of silently dropped.
    """
    if not keys:
        return pd.DataFrame()

    work = df.sort_values(keys + ["timestamp"]).copy()
    gap = work.groupby(keys)["timestamp"].diff().dt.total_seconds()
    work["seconds_since_prev"] = gap
    work["is_near_dup"] = gap.le(window_minutes * 60)

    # keep whole groups that contain at least one near-duplicate
    grp = work.groupby(keys)["is_near_dup"].transform("any")
    hits = work[grp].copy()
    if hits.empty:
        return hits

    hits["group_id"] = hits.groupby(keys).ngroup() + 1
    hits["dup_rank"] = hits.groupby(keys).cumcount() + 1
    cols = ["group_id", "dup_rank", "timestamp", "seconds_since_prev",
            *keys, "severity", "action_taken", "anomaly_score"]
    cols = [c for i, c in enumerate(cols) if c not in cols[:i]]  # dedupe cols
    return hits[cols].sort_values(["group_id", "dup_rank"]).reset_index(drop=True)


def dedup_stats(df: pd.DataFrame, hits: pd.DataFrame) -> dict:
    n_dups = int(hits["dup_rank"].gt(1).sum()) if not hits.empty else 0
    return {
        "events_scanned": len(df),
        "suspected_duplicates": n_dups,
        "dup_rate_pct": round(100 * n_dups / max(len(df), 1), 3),
        "groups": int(hits["group_id"].nunique()) if not hits.empty else 0,
    }
