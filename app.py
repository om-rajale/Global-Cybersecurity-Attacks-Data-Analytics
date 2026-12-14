"""
CyberLens - Global Cybersecurity Attacks Analytics Platform
===========================================================
End-to-end analytics over 40,000 network attack events:
ETL -> SQLite warehouse -> interactive BI -> ML & triage -> data quality.

Run:  streamlit run app.py
"""

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src import db, etl, ml, quality, scoring
from src.sql_library import QUERIES

# ==========================================================================
# PAGE CONFIG + THEME
# ==========================================================================
st.set_page_config(page_title="CyberLens | Threat Analytics",
                   page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.stApp {
    background: linear-gradient(135deg, #0f172a 0%, #1e293b 50%, #0f172a 100%);
    color: #f8fafc;
}
section[data-testid="stSidebar"] {
    background: rgba(15, 23, 42, 0.95);
    border-right: 1px solid rgba(255,255,255,0.08);
}
.glass-panel {
    background: rgba(30, 41, 59, 0.45);
    border: 1px solid rgba(255,255,255,0.08);
    border-radius: 20px;
    padding: 22px;
    margin-bottom: 18px;
}
.glass-card {
    background: rgba(255,255,255,0.04);
    border: 1px solid rgba(255,255,255,0.06);
    border-radius: 14px;
    padding: 14px;
    text-align: center;
}
.glass-header {
    font-size: 22px; font-weight: 700; margin: 4px 0 10px 0;
    background: -webkit-linear-gradient(45deg, #60a5fa, #a78bfa);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent;
}
.metric-title { font-size: 12px; font-weight: 600; color: #94a3b8;
                text-transform: uppercase; letter-spacing: 1px; margin-bottom: 6px; }
.metric-value { font-size: 26px; font-weight: 700; color: #ffffff; }
header {visibility: hidden;} #MainMenu {visibility: hidden;} footer {visibility: hidden;}
</style>
""", unsafe_allow_html=True)

PLOT_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
    font=dict(color="#f8fafc"), margin=dict(t=48, b=30, l=30, r=30),
)
SEV_COLORS = {"High": "#ef4444", "Medium": "#f59e0b", "Low": "#22c55e"}


def metric(col, title, value, color="#ffffff"):
    col.markdown(
        f'<div class="glass-card"><div class="metric-title">{title}</div>'
        f'<div class="metric-value" style="color:{color};">{value}</div></div>',
        unsafe_allow_html=True)


def style(fig, **kw):
    fig.update_layout(**PLOT_LAYOUT, **kw)
    return fig


# ==========================================================================
# DATA (cached)
# ==========================================================================
@st.cache_data(show_spinner="Running ETL pipeline...")
def load_all():
    raw = etl.extract()
    clean = etl.transform(raw)
    profile = etl.validate(raw)
    checks = etl.validation_checks(raw)
    return raw.shape, clean, profile, checks


@st.cache_data(show_spinner="Building SQLite warehouse...")
def warehouse(_clean_hash: int):
    _, clean, _, _ = load_all()
    return db.ensure_database(clean)


@st.cache_data(show_spinner="Scoring events...")
def scored_events():
    _, clean, _, _ = load_all()
    return scoring.score_events(clean)


@st.cache_data(show_spinner="Training severity model (one-time)...")
def severity_model():
    _, clean, _, _ = load_all()
    return ml.train_severity_model(clean)


@st.cache_data(show_spinner="Fitting IsolationForest...")
def anomalies():
    _, clean, _, _ = load_all()
    return ml.detect_anomalies(clean)


raw_shape, data, profile, checks = load_all()
warehouse(len(data))

# ==========================================================================
# SIDEBAR - GLOBAL FILTERS
# ==========================================================================
st.sidebar.markdown("## 🛡️ CyberLens")
st.sidebar.caption("Global Cybersecurity Attacks Analytics Platform")

dmin, dmax = data["timestamp"].min().date(), data["timestamp"].max().date()
date_range = st.sidebar.date_input("Date range", (dmin, dmax),
                                   min_value=dmin, max_value=dmax)
f_attack = st.sidebar.multiselect("Attack type", sorted(data["attack_type"].unique()))
f_sev = st.sidebar.multiselect("Severity", ["High", "Medium", "Low"])
f_proto = st.sidebar.multiselect("Protocol", sorted(data["protocol"].unique()))
f_seg = st.sidebar.multiselect("Network segment", sorted(data["network_segment"].unique()))

fdf = data
if isinstance(date_range, tuple) and len(date_range) == 2:
    fdf = fdf[(fdf["timestamp"].dt.date >= date_range[0]) &
              (fdf["timestamp"].dt.date <= date_range[1])]
if f_attack:
    fdf = fdf[fdf["attack_type"].isin(f_attack)]
if f_sev:
    fdf = fdf[fdf["severity"].isin(f_sev)]
if f_proto:
    fdf = fdf[fdf["protocol"].isin(f_proto)]
if f_seg:
    fdf = fdf[fdf["network_segment"].isin(f_seg)]

st.sidebar.markdown(f"**{len(fdf):,}** of {len(data):,} events selected")
st.sidebar.download_button("⬇ Download filtered data (CSV)",
                           fdf.to_csv(index=False).encode(),
                           "filtered_events.csv", "text/csv")
with st.sidebar.expander("About this project"):
    st.markdown(
        "ETL → SQLite warehouse → BI dashboards → risk triage, ML & "
        "data-quality engine, built on 40K raw attack events. "
        "Source dataset: Kaggle *Cybersecurity Attacks* (synthetic telemetry)."
    )

# ==========================================================================
# HEADER
# ==========================================================================
st.markdown(
    '<div class="glass-panel" style="text-align:center;">'
    '<div class="glass-header" style="font-size:34px;">CyberLens — Threat Analytics</div>'
    f'<div style="color:#94a3b8;">ETL · SQL · BI · ML on {raw_shape[0]:,} raw events '
    f'({raw_shape[1]} columns) · {dmin} → {dmax}</div></div>',
    unsafe_allow_html=True)

if fdf.empty:
    st.warning("No events match the current filters - widen the selection.")
    st.stop()

tab_ov, tab_tr, tab_net, tab_ml, tab_dq, tab_sql = st.tabs(
    ["📊 Overview", "📈 Trends & Forecast", "🌐 Network Intel",
     "🎯 Risk, Triage & ML", "🧪 Data Quality", "🧮 SQL Lab"])

# ==========================================================================
# TAB 1 - OVERVIEW
# ==========================================================================
with tab_ov:
    span_days = max((fdf["timestamp"].max() - fdf["timestamp"].min()).days, 1)
    c1, c2, c3, c4, c5 = st.columns(5)
    metric(c1, "Events", f"{len(fdf):,}")
    metric(c2, "Events / day", f"{len(fdf)/span_days:,.1f}")
    metric(c3, "Alert rate", f"{100*fdf['alert_triggered'].mean():.1f}%")
    metric(c4, "High severity", f"{(fdf['severity']=='High').sum():,}", "#ef4444")
    metric(c5, "Avg anomaly score", f"{fdf['anomaly_score'].mean():.1f}")

    weekly = fdf.set_index("timestamp").resample("W").size().reset_index(name="events")
    st.plotly_chart(style(px.area(weekly, x="timestamp", y="events",
                    title="Weekly event volume",
                    color_discrete_sequence=["#3b82f6"])), width="stretch")

    col1, col2 = st.columns(2)
    with col1:
        atk = fdf["attack_type"].value_counts().reset_index()
        atk.columns = ["Attack type", "Events"]
        st.plotly_chart(style(px.pie(atk, names="Attack type", values="Events",
                        hole=0.55, title="Attack type mix",
                        color_discrete_sequence=px.colors.sequential.Plasma_r)),
                        width="stretch")
    with col2:
        mix = (fdf.groupby(["traffic_type", "severity"]).size()
               .reset_index(name="events"))
        st.plotly_chart(style(px.bar(mix, x="traffic_type", y="events",
                        color="severity", color_discrete_map=SEV_COLORS,
                        title="Severity mix by targeted service", barmode="stack")),
                        width="stretch")

    seg = (fdf.groupby(["network_segment", "attack_type"]).size()
           .reset_index(name="events"))
    st.plotly_chart(style(px.bar(seg, x="network_segment", y="events",
                    color="attack_type", barmode="group",
                    title="Attack types across network segments",
                    color_discrete_sequence=px.colors.qualitative.Set2)),
                    width="stretch")

# ==========================================================================
# TAB 2 - TRENDS & FORECAST
# ==========================================================================
with tab_tr:
    monthly = (fdf.groupby(["month", "attack_type"]).size()
               .reset_index(name="events"))
    st.plotly_chart(style(px.line(monthly, x="month", y="events",
                    color="attack_type", markers=True,
                    title="Monthly events by attack type",
                    color_discrete_sequence=px.colors.qualitative.Set2)),
                    width="stretch")

    col1, col2 = st.columns(2)
    with col1:
        order = ["Monday", "Tuesday", "Wednesday", "Thursday",
                 "Friday", "Saturday", "Sunday"]
        heat = (fdf.groupby(["weekday", "hour"]).size().reset_index(name="events")
                .pivot(index="weekday", columns="hour", values="events")
                .reindex(order))
        st.plotly_chart(style(px.imshow(heat, aspect="auto",
                        color_continuous_scale="Viridis",
                        title="Attack intensity: weekday × hour",
                        labels=dict(color="events"))), width="stretch")
    with col2:
        sev_m = (fdf.groupby(["month", "severity"]).size()
                 .reset_index(name="events"))
        st.plotly_chart(style(px.area(sev_m, x="month", y="events",
                        color="severity", color_discrete_map=SEV_COLORS,
                        title="Severity trend over time")), width="stretch")

    st.markdown('<div class="glass-header">8-week volume forecast</div>',
                unsafe_allow_html=True)
    fc = ml.forecast_weekly(fdf)
    hist = fc[fc["kind"] == "actual"]
    fut = fc[fc["kind"] == "forecast"]
    fig = go.Figure()
    fig.add_scatter(x=hist["timestamp"], y=hist["events"], name="Actual",
                    line=dict(color="#3b82f6"))
    fig.add_scatter(x=fut["timestamp"], y=fut["hi"], name="95% band",
                    line=dict(width=0), showlegend=False)
    fig.add_scatter(x=fut["timestamp"], y=fut["lo"], fill="tonexty",
                    fillcolor="rgba(167,139,250,0.25)", line=dict(width=0),
                    name="95% confidence")
    fig.add_scatter(x=fut["timestamp"], y=fut["events"], name="Forecast",
                    line=dict(color="#a78bfa", dash="dash"))
    st.plotly_chart(style(fig, title="Weekly volume: actual vs linear-trend forecast"),
                    width="stretch")
    st.info("Simple, explainable model by design: linear trend + empirical 95% band. "
            "Event volume in this dataset is stable, so a flat forecast is the "
            "honest call - and the band quantifies the uncertainty.")

# ==========================================================================
# TAB 3 - NETWORK INTEL
# ==========================================================================
with tab_net:
    c1, c2, c3 = st.columns(3)
    metric(c1, "Unique source IPs", f"{fdf['src_ip'].nunique():,}")
    metric(c2, "Unique destination IPs", f"{fdf['dst_ip'].nunique():,}")
    metric(c3, "Top targeted service", fdf["traffic_type"].mode()[0])

    col1, col2 = st.columns(2)
    with col1:
        states = fdf["state"].value_counts().head(12).reset_index()
        states.columns = ["State", "Events"]
        st.plotly_chart(style(px.bar(states, x="State", y="Events",
                        title="Top source states", color="Events",
                        color_continuous_scale="Magma")), width="stretch")
    with col2:
        ports = (fdf["dst_port"].dropna().astype(int).astype(str)
                 .value_counts().head(10).reset_index())
        ports.columns = ["Destination port", "Events"]
        st.plotly_chart(style(px.bar(ports, x="Destination port", y="Events",
                        title="Top destination ports", color="Events",
                        color_continuous_scale="Teal")), width="stretch")

    col1, col2 = st.columns(2)
    with col1:
        st.plotly_chart(style(px.sunburst(
            fdf.groupby(["protocol", "traffic_type"]).size().reset_index(name="events"),
            path=["protocol", "traffic_type"], values="events",
            title="Protocol → service breakdown",
            color_discrete_sequence=px.colors.qualitative.Pastel)),
            width="stretch")
    with col2:
        pc = fdf["dst_port_class"].value_counts().reset_index()
        pc.columns = ["Port class", "Events"]
        st.plotly_chart(style(px.pie(pc, names="Port class", values="Events",
                        hole=0.5, title="Destination-port classes")),
                        width="stretch")

    st.markdown('<div class="glass-header">Noisiest source network blocks</div>',
                unsafe_allow_html=True)
    st.caption("Individual attacker IPs are near-unique in this synthetic dataset, "
               "so repeat-offender hunting rolls up to the /8 network block - "
               "the same entity-aggregation pattern, one level up.")
    blk = fdf.assign(block=fdf["src_ip"].str.split(".").str[0] + ".x.x.x")
    rep = (blk.groupby("block").agg(
        events=("block", "size"),
        distinct_ips=("src_ip", "nunique"),
        high_severity=("severity", lambda s: int((s == "High").sum())),
        avg_anomaly=("anomaly_score", "mean")).reset_index())
    rep = rep.sort_values("events", ascending=False).head(15)
    rep["avg_anomaly"] = rep["avg_anomaly"].round(1)
    st.dataframe(rep, width="stretch", hide_index=True)

# ==========================================================================
# TAB 4 - RISK, TRIAGE & ML
# ==========================================================================
with tab_ml:
    st.markdown('<div class="glass-header">1 · Risk scoring & triage queues</div>',
                unsafe_allow_html=True)
    st.caption("Every event gets a composite 0-1 risk score "
               "(35% severity · 30% anomaly score · 15% IoC · 10% alert · "
               "10% not-blocked), then routes to a queue - the same "
               "score → rank → route pattern behind case-disposition systems.")

    sc = scored_events()
    sc_f = sc.loc[fdf.index]
    qsum = scoring.queue_summary(sc_f)

    col1, col2 = st.columns([1.2, 1])
    with col1:
        st.dataframe(qsum, width="stretch", hide_index=True)
    with col2:
        st.plotly_chart(style(px.bar(qsum, x="triage_queue", y="events",
                        color="triage_queue", title="Events per triage queue",
                        color_discrete_sequence=["#ef4444", "#f59e0b",
                                                 "#3b82f6", "#64748b"])),
                        width="stretch")

    st.markdown("**Highest-risk events right now**")
    top = sc_f.nlargest(10, "risk_score")[
        ["timestamp", "src_ip", "attack_type", "severity",
         "anomaly_score", "action_taken", "risk_score", "triage_queue"]]
    st.dataframe(top, width="stretch", hide_index=True)

    st.markdown('<div class="glass-header">2 · Anomaly detection (IsolationForest)</div>',
                unsafe_allow_html=True)
    an = anomalies().loc[fdf.index]
    n_out = int(an["is_outlier"].sum())
    c1, c2 = st.columns([1, 3])
    metric(c1, "Outliers flagged", f"{n_out:,} ({100*n_out/max(len(an),1):.1f}%)", "#f59e0b")
    with c2:
        sample = an.sample(min(6000, len(an)), random_state=1)
        st.plotly_chart(style(px.scatter(
            sample, x="packet_length", y="anomaly_score",
            color="is_outlier", opacity=0.55,
            color_discrete_map={True: "#ef4444", False: "#334155"},
            title="Outliers in packet-length × anomaly-score space")),
            width="stretch")

    st.markdown('<div class="glass-header">3 · Severity classifier - an honest evaluation</div>',
                unsafe_allow_html=True)
    if st.button("Train & evaluate RandomForest (25% hold-out)", type="primary"):
        res = severity_model()
        delta = res["accuracy"] - res["baseline"]
        c1, c2, c3 = st.columns(3)
        metric(c1, "Test accuracy", f"{100*res['accuracy']:.1f}%")
        metric(c2, "Majority-class baseline", f"{100*res['baseline']:.1f}%")
        metric(c3, "Lift over baseline", f"{100*delta:+.1f} pts",
               "#22c55e" if delta > 0.02 else "#f59e0b")
        col1, col2 = st.columns(2)
        with col1:
            st.plotly_chart(style(px.imshow(res["confusion"], text_auto=True,
                            color_continuous_scale="Blues",
                            title="Confusion matrix (test set)")),
                            width="stretch")
        with col2:
            st.plotly_chart(style(px.bar(res["importances"], x="importance",
                            y="feature", orientation="h",
                            title="Top feature importances")),
                            width="stretch")
        st.info("**Why accuracy ≈ baseline:** this Kaggle dataset is synthetically "
                "generated, so features carry almost no real signal about severity. "
                "A correct pipeline *detects* that instead of hiding it - always "
                "compare a model against the majority-class baseline before "
                "trusting its accuracy.")

# ==========================================================================
# TAB 5 - DATA QUALITY
# ==========================================================================
with tab_dq:
    score = quality.quality_score(profile, checks, raw_shape[0])
    c1, c2, c3 = st.columns(3)
    metric(c1, "Data quality score", f"{score}/100",
           "#22c55e" if score >= 80 else "#f59e0b")
    metric(c2, "Integrity checks passed",
           f"{(checks['status']=='PASS').sum()}/{len(checks)}")
    metric(c3, "Columns with nulls", f"{(profile['nulls']>0).sum()}/{len(profile)}")

    col1, col2 = st.columns([1.3, 1])
    with col1:
        st.markdown("**Integrity checks (raw file)**")
        st.dataframe(checks, width="stretch", hide_index=True)
    with col2:
        nn = profile[profile["nulls"] > 0].sort_values("null_pct", ascending=False)
        st.plotly_chart(style(px.bar(nn, x="null_pct", y="column",
                        orientation="h", title="Missing values by column (%)",
                        color_discrete_sequence=["#f59e0b"])),
                        width="stretch")

    with st.expander("Full column profile"):
        st.dataframe(profile, width="stretch", hide_index=True)

    st.markdown('<div class="glass-header">Near-duplicate event detection</div>',
                unsafe_allow_html=True)
    st.caption("Flags events repeating the same key within a time window - how "
               "re-fired alerts and duplicate tickets are caught in "
               "case-management systems. Keys and window are configurable.")
    c1, c2 = st.columns([2, 1])
    keys = c1.multiselect("Duplicate key",
                          ["src_ip", "dst_ip", "attack_type", "traffic_type",
                           "network_segment", "severity"],
                          default=["src_ip", "attack_type"])
    window = c2.slider("Time window (minutes)", 5, 24*60, 60, step=5)
    hits = quality.near_duplicates(data, keys, window)
    stats = quality.dedup_stats(data, hits)
    c1, c2, c3 = st.columns(3)
    metric(c1, "Events scanned", f"{stats['events_scanned']:,}")
    metric(c2, "Suspected duplicates", f"{stats['suspected_duplicates']:,}",
           "#ef4444" if stats["suspected_duplicates"] else "#22c55e")
    metric(c3, "Duplicate rate", f"{stats['dup_rate_pct']}%")
    if hits.empty:
        st.info("No near-duplicates at this key/window - expected: this synthetic "
                "dataset draws IPs almost uniquely. The detection logic is proven "
                "by an injected-duplicate case in `tests/test_pipeline.py`. "
                "Note that very loose keys (e.g. attack_type alone) flag almost "
                "everything - choosing the right key is the real design decision.")
    else:
        st.dataframe(hits.head(200), width="stretch", hide_index=True)

# ==========================================================================
# TAB 6 - SQL LAB
# ==========================================================================
with tab_sql:
    st.caption("All analytics below run as real SQL against the local SQLite "
               "warehouse (cyberlens.db) built by the ETL pipeline. "
               "The lab is read-only: only SELECT / WITH statements execute.")

    name = st.selectbox("Curated analysis", list(QUERIES.keys()))
    q = QUERIES[name]
    st.markdown(f"*Concepts: {q['tags']}*")
    st.code(q["sql"].strip(), language="sql")
    try:
        res = db.run_query(q["sql"])
        st.dataframe(res, width="stretch", hide_index=True)
        st.download_button("⬇ Download result (CSV)", res.to_csv(index=False).encode(),
                           "query_result.csv", "text/csv", key="dl_" + name)
    except Exception as e:  # pragma: no cover
        st.error(f"Query failed: {e}")

    st.markdown('<div class="glass-header">Write your own SQL</div>',
                unsafe_allow_html=True)
    custom = st.text_area("Query the `events` table (read-only)",
                          "SELECT attack_type, severity, COUNT(*) AS events\n"
                          "FROM events\nGROUP BY attack_type, severity\n"
                          "ORDER BY events DESC;", height=140)
    if st.button("Run query"):
        try:
            res = db.run_query(custom)
            st.success(f"{len(res):,} rows")
            st.dataframe(res, width="stretch", hide_index=True)
        except ValueError as ve:
            st.error(str(ve))
        except Exception as e:
            st.error(f"SQL error: {e}")

    with st.expander("Table schema: events"):
        st.dataframe(pd.DataFrame({
            "column": data.columns,
            "dtype": [str(t) for t in data.dtypes],
        }), width="stretch", hide_index=True)

st.markdown('<div style="text-align:center; color:#64748b; font-size:13px; '
            'margin-top:18px;">CyberLens · built by Om Rajale · '
            'ETL → SQL → BI → ML, end to end</div>', unsafe_allow_html=True)
