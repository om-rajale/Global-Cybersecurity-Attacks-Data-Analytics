"""
Curated SQL analytics library.

Each entry is a real business question answered with SQL that runs
against the local SQLite warehouse - including aggregations, CTEs and
window functions (LAG, RANK, SUM OVER). The SQL text is displayed in
the app next to its result, so the logic is fully transparent.
"""

QUERIES = {
    "Monthly attack volume with month-over-month % change": {
        "tags": "CTE - LAG() window function - trend analysis",
        "sql": """
WITH monthly AS (
    SELECT month, COUNT(*) AS events
    FROM events
    GROUP BY month
)
SELECT
    month,
    events,
    LAG(events) OVER (ORDER BY month)                        AS prev_month,
    ROUND(100.0 * (events - LAG(events) OVER (ORDER BY month))
          / LAG(events) OVER (ORDER BY month), 1)            AS mom_change_pct
FROM monthly
ORDER BY month;
""",
    },
    "Attack types ranked inside each network segment": {
        "tags": "RANK() OVER (PARTITION BY ...) - segment comparison",
        "sql": """
SELECT
    network_segment,
    attack_type,
    COUNT(*)                                                           AS events,
    RANK() OVER (PARTITION BY network_segment ORDER BY COUNT(*) DESC)  AS rank_in_segment
FROM events
GROUP BY network_segment, attack_type
ORDER BY network_segment, rank_in_segment;
""",
    },
    "Severity mix (%) by traffic type": {
        "tags": "conditional aggregation - percentage share",
        "sql": """
SELECT
    traffic_type,
    COUNT(*)                                                    AS total_events,
    ROUND(100.0 * SUM(CASE WHEN severity = 'High'   THEN 1 ELSE 0 END) / COUNT(*), 1) AS high_pct,
    ROUND(100.0 * SUM(CASE WHEN severity = 'Medium' THEN 1 ELSE 0 END) / COUNT(*), 1) AS medium_pct,
    ROUND(100.0 * SUM(CASE WHEN severity = 'Low'    THEN 1 ELSE 0 END) / COUNT(*), 1) AS low_pct
FROM events
GROUP BY traffic_type
ORDER BY high_pct DESC;
""",
    },
    "Noisiest source network blocks (/8 aggregation)": {
        "tags": "CTE - string functions - entity aggregation",
        "sql": """
WITH blocks AS (
    SELECT
        SUBSTR(src_ip, 1, INSTR(src_ip, '.') - 1) AS src_block,
        src_ip, severity, anomaly_score
    FROM events
)
SELECT
    src_block || '.x.x.x'                               AS network_block,
    COUNT(*)                                            AS events,
    COUNT(DISTINCT src_ip)                              AS distinct_ips,
    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END)  AS high_severity,
    ROUND(AVG(anomaly_score), 1)                        AS avg_anomaly
FROM blocks
GROUP BY src_block
ORDER BY events DESC
LIMIT 20;
""",
    },
    "Cumulative share of events by attack type over years": {
        "tags": "SUM() OVER - running totals",
        "sql": """
WITH yearly AS (
    SELECT year, attack_type, COUNT(*) AS events
    FROM events
    GROUP BY year, attack_type
)
SELECT
    year,
    attack_type,
    events,
    SUM(events) OVER (PARTITION BY attack_type ORDER BY year) AS cumulative_events
FROM yearly
ORDER BY attack_type, year;
""",
    },
    "Alert effectiveness: how often alerts fire on high-severity events": {
        "tags": "boolean aggregation - operational KPI",
        "sql": """
SELECT
    severity,
    COUNT(*)                                               AS events,
    SUM(alert_triggered)                                   AS alerts_fired,
    ROUND(100.0 * SUM(alert_triggered) / COUNT(*), 1)      AS alert_rate_pct,
    SUM(CASE WHEN action_taken = 'Blocked' THEN 1 END)     AS blocked,
    ROUND(100.0 * SUM(CASE WHEN action_taken = 'Blocked' THEN 1 ELSE 0 END) / COUNT(*), 1) AS block_rate_pct
FROM events
GROUP BY severity
ORDER BY CASE severity WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END;
""",
    },
    "Busiest attack hours (hour-of-day profile)": {
        "tags": "time bucketing - operations staffing view",
        "sql": """
SELECT
    hour,
    COUNT(*)                                          AS events,
    SUM(CASE WHEN severity = 'High' THEN 1 ELSE 0 END) AS high_severity,
    ROUND(AVG(anomaly_score), 1)                      AS avg_anomaly
FROM events
GROUP BY hour
ORDER BY events DESC
LIMIT 10;
""",
    },
}
