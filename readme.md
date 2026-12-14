# CyberLens 🛡️ — Global Cybersecurity Attacks Analytics Platform

An end-to-end **data analytics platform** over 40,000 network attack events:
a real **ETL pipeline**, a **SQLite analytics warehouse** queried with
window-function SQL, an interactive **BI dashboard**, a **risk-scoring &
triage engine**, **machine learning** with honest evaluation, and a
**data-quality / duplicate-detection** module.

Built with **Python · Pandas · SQL (SQLite) · Plotly · Streamlit · scikit-learn**.

---

## 🚀 Quick start (3 commands)

```bash
pip install -r requirements.txt
streamlit run app.py          # ETL + warehouse build run automatically
pytest -q                     # optional: run the test suite
```

The app opens at `http://localhost:8501`. First launch takes ~20–30 s while
the ETL pipeline cleans the raw CSV and builds `cyberlens.db`; afterwards
everything is cached.

---

## 🧭 What's inside

| Tab | What it shows | Skills it demonstrates |
|---|---|---|
| 📊 Overview | KPI cards, weekly volume, attack/severity mix, segment comparison | BI design, KPI definition |
| 📈 Trends & Forecast | Monthly trends, weekday×hour heatmap, 8-week volume forecast with 95% band | time-series analysis, forecasting |
| 🌐 Network Intel | Top states/ports, protocol→service sunburst, repeat-offender IP hunting | entity-level aggregation |
| 🎯 Risk, Triage & ML | Composite risk score → P1–P4 triage queues, IsolationForest anomaly detection, RandomForest severity model **evaluated against a baseline** | explainable scoring, ML evaluation discipline |
| 🧪 Data Quality | Composite quality score, 8 integrity checks, null profiling, **configurable near-duplicate detection** | data validation, dedup logic |
| 🧮 SQL Lab | 7 curated analyses with visible SQL (CTEs, `LAG`, `RANK`, `SUM OVER`) + a guarded read-only query console | production-style SQL |

---

## 🏗️ Architecture

```
cybersecurity_attacks.csv  (40K raw events, 25 columns)
        │
        ▼
src/etl.py        extract → transform (types, flags, features) → validate
        │
        ├──────────────► src/quality.py   integrity checks · null profile ·
        │                                 near-duplicate detection
        ▼
src/db.py         SQLite warehouse (indexed `events` table, read-only guard)
        │
        ├──► src/sql_library.py   curated window-function SQL analyses
        ├──► src/scoring.py       risk score (documented weights) → triage queues
        ├──► src/ml.py            severity model + IsolationForest + forecast
        ▼
app.py            Streamlit BI layer (6 tabs, global filters, CSV export)
```

Design choices worth noting:

- **ETL is separated from the UI** — `python -m src.etl` runs headless; the
  dashboard is just a consumer of the cleaned schema.
- **SQL is first-class, not hidden** — every curated analysis displays its
  SQL beside its result, and the console enforces read-only access
  (SELECT/WITH only, statement blocklist, row cap).
- **The ML is evaluated honestly** — the severity model is always compared
  to the majority-class baseline. On this synthetic dataset the features
  carry little signal and the app says so, because detecting a no-signal
  dataset is the skill, not inflating accuracy.
- **Duplicate detection is configurable** — choose the key columns and time
  window; flagged groups stay reviewable instead of being silently dropped
  (the pattern used for de-duplicating tickets/alerts in case-management
  systems).

---

## 📁 Project structure

```
├── app.py                      # Streamlit application (UI layer only)
├── cybersecurity_attacks.csv   # raw dataset (Kaggle: "Cybersecurity Attacks")
├── cyberlens.db                # SQLite warehouse (auto-generated, gitignored)
├── requirements.txt
├── src/
│   ├── etl.py                  # extract / transform / validate
│   ├── db.py                   # warehouse build + guarded queries
│   ├── sql_library.py          # curated SQL analyses
│   ├── scoring.py              # risk scoring + triage queues
│   ├── ml.py                   # classifier, anomaly detection, forecast
│   └── quality.py              # quality score + near-duplicate detection
└── tests/
    └── test_pipeline.py        # pytest: ETL schema, score bounds, dedup, SQL guard
```

---

## 📊 Dataset

[Kaggle — Cybersecurity Attacks](https://www.kaggle.com/datasets/teamincribo/cyber-security-attacks)
(~40K synthetic network telemetry events, 2020–2023: IPs, ports, protocols,
attack types, severity, anomaly scores, IoC/alert flags, geo data).
Being synthetic, it is ideal for demonstrating pipeline and evaluation
discipline; the README and app label its limits explicitly.

---

## 🗺️ Roadmap

- [ ] Streamlit Cloud deployment
- [ ] Swap SQLite for Snowflake/Postgres behind the same query layer
- [ ] Scheduled ETL (cron/Airflow) with incremental loads
- [ ] Alerting webhook when P1 queue exceeds a threshold

## 👨‍💻 Author

**Om Rajale** — [GitHub @om-rajale](https://github.com/om-rajale) ·
[LinkedIn](https://linkedin.com/in/om-rajale-432599296)
