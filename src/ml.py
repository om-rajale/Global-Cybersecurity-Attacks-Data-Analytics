"""
Machine-learning layer: three honest, fully-evaluated workflows.

1. Severity classifier  - RandomForest with a majority-class baseline.
   On this synthetic Kaggle dataset the features carry almost no signal,
   and the app SAYS so: the point is demonstrating a correct train/test
   workflow and how to detect a no-signal dataset, not inflating accuracy.
2. Anomaly detection    - IsolationForest over numeric telemetry.
3. Volume forecasting   - linear-trend forecast of weekly event volume
   with an empirical confidence band.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LinearRegression
from sklearn.metrics import accuracy_score, confusion_matrix
from sklearn.model_selection import train_test_split

RANDOM_STATE = 42

CAT_FEATURES = ["protocol", "traffic_type", "packet_type", "attack_type",
                "network_segment", "log_source", "dst_port_class"]
NUM_FEATURES = ["packet_length", "anomaly_score", "hour",
                "ioc_detected", "alert_triggered", "is_weekend"]
TARGET = "severity"


# --------------------------------------------------------------------------
# 1. Severity classifier (with honest baseline)
# --------------------------------------------------------------------------
def train_severity_model(df: pd.DataFrame) -> dict:
    X = pd.get_dummies(df[CAT_FEATURES + NUM_FEATURES], columns=CAT_FEATURES)
    y = df[TARGET]

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.25, random_state=RANDOM_STATE, stratify=y
    )

    model = RandomForestClassifier(
        n_estimators=120, max_depth=12, n_jobs=-1, random_state=RANDOM_STATE
    )
    model.fit(X_tr, y_tr)
    pred = model.predict(X_te)

    labels = ["Low", "Medium", "High"]
    cm = confusion_matrix(y_te, pred, labels=labels)
    importances = (
        pd.DataFrame({"feature": X.columns, "importance": model.feature_importances_})
        .sort_values("importance", ascending=False)
        .head(12)
        .reset_index(drop=True)
    )

    return {
        "accuracy": accuracy_score(y_te, pred),
        "baseline": y_te.value_counts(normalize=True).max(),  # majority class
        "confusion": pd.DataFrame(cm, index=labels, columns=labels),
        "importances": importances,
        "n_train": len(X_tr),
        "n_test": len(X_te),
    }


# --------------------------------------------------------------------------
# 2. Anomaly detection
# --------------------------------------------------------------------------
def detect_anomalies(df: pd.DataFrame, contamination: float = 0.02) -> pd.DataFrame:
    feats = df[["packet_length", "anomaly_score", "src_port", "dst_port", "hour"]].fillna(0)
    iso = IsolationForest(
        n_estimators=100, contamination=contamination, random_state=RANDOM_STATE
    )
    flags = iso.fit_predict(feats)
    out = df.copy()
    out["isolation_score"] = iso.decision_function(feats).round(4)
    out["is_outlier"] = flags == -1
    return out


# --------------------------------------------------------------------------
# 3. Weekly volume forecast
# --------------------------------------------------------------------------
def forecast_weekly(df: pd.DataFrame, horizon_weeks: int = 8) -> pd.DataFrame:
    weekly = (
        df.set_index("timestamp").resample("W").size().rename("events").reset_index()
    )
    # drop first/last partial weeks so the trend is not skewed
    if len(weekly) > 2:
        weekly = weekly.iloc[1:-1].reset_index(drop=True)

    t = np.arange(len(weekly)).reshape(-1, 1)
    reg = LinearRegression().fit(t, weekly["events"])
    resid_std = float(np.std(weekly["events"] - reg.predict(t)))

    future_t = np.arange(len(weekly), len(weekly) + horizon_weeks).reshape(-1, 1)
    future_dates = pd.date_range(
        weekly["timestamp"].iloc[-1] + pd.Timedelta(weeks=1),
        periods=horizon_weeks, freq="W",
    )
    fc = pd.DataFrame({
        "timestamp": future_dates,
        "events": reg.predict(future_t),
        "kind": "forecast",
    })
    fc["lo"] = fc["events"] - 1.96 * resid_std
    fc["hi"] = fc["events"] + 1.96 * resid_std

    hist = weekly.copy()
    hist["kind"] = "actual"
    return pd.concat([hist, fc], ignore_index=True)
