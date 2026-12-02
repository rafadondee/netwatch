"""NetWatch dashboard (Streamlit).

Run:  streamlit run dashboard.py
The dashboard reads the SQLite database. The button in the sidebar runs
one monitoring cycle (the same as: python -m netwatch.monitor --once).
"""

import os
from datetime import datetime, timedelta

import pandas as pd
import streamlit as st

from netwatch import config, database, monitor

DB_PATH = os.environ.get("NETWATCH_DB", str(config.DB_PATH))
AUTH_LOG = os.environ.get("NETWATCH_AUTH_LOG", config.AUTH_LOG_PATH)

st.set_page_config(page_title="NetWatch", page_icon="🛰️", layout="wide")


def load(query, params=()):
    conn = database.connect(DB_PATH)
    try:
        return pd.read_sql_query(query, conn, params=params)
    finally:
        conn.close()


def to_local(series):
    """Convert ISO strings to local times without timezone (easy to plot)."""
    return series.apply(lambda v: datetime.fromisoformat(v).astimezone().replace(tzinfo=None))


# --- Sidebar ---------------------------------------------------------------
st.sidebar.title("NetWatch")
st.sidebar.caption("Lightweight Infrastructure & Security Monitoring")
if st.sidebar.button("Run checks now", type="primary"):
    with st.spinner("Running network checks and reading logs..."):
        conn = database.connect(DB_PATH)
        summary = monitor.run_cycle(conn, AUTH_LOG, quiet=True)
        conn.close()
    st.sidebar.success(f"Done: {len(summary['results'])} checks.")
    if summary["scan"]["error"]:
        st.sidebar.warning(summary["scan"]["error"])
    else:
        st.sidebar.info(f"Log source: {summary['scan']['source']}")
hours = st.sidebar.selectbox("History period", [1, 6, 24, 168, 720], index=2,
                             format_func=lambda h: f"Last {h} hours" if h < 168 else f"Last {h // 24} days")
st.sidebar.caption(f"Database: {DB_PATH}")
since = (datetime.now().astimezone() - timedelta(hours=hours)).isoformat(timespec="seconds")

st.title("🛰️ NetWatch dashboard")

# --- 1. General status (latest result of each target) -----------------------
latest = load(
    "SELECT c.check_type, c.target, c.status, c.latency_ms, c.detail, c.checked_at "
    "FROM checks c JOIN (SELECT MAX(id) AS id FROM checks GROUP BY check_type, target) l "
    "ON c.id = l.id ORDER BY c.check_type, c.target"
)

if latest.empty:
    st.info("No data yet. Click **Run checks now** or run `python -m netwatch.monitor --once`.")
    st.stop()

up = int((latest["status"] == "UP").sum())
down = int((latest["status"] == "DOWN").sum())
events_24h = load(
    "SELECT COUNT(*) AS n FROM security_events WHERE event_time >= ?",
    (since,),
)["n"][0]
alerts_period = load("SELECT COUNT(*) AS n FROM alerts WHERE created_at >= ?", (since,))["n"][0]

col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Overall status", "OK" if down == 0 else "DEGRADED")
col2.metric("Services UP", up)
col3.metric("Services DOWN", down)
col4.metric("SSH failures (period)", int(events_24h))
col5.metric("Alerts (period)", int(alerts_period))
st.caption(f"Last check: {latest['checked_at'].max()}")

st.subheader("Services")
view = latest.rename(columns={"check_type": "type", "latency_ms": "latency (ms)",
                              "checked_at": "last check"})
st.dataframe(
    view.style.map(lambda s: "color: #15803d; font-weight: 600" if s == "UP"
                   else "color: #b91c1c; font-weight: 600", subset=["status"])
    .format({"latency (ms)": "{:.1f}"}, na_rep="-"),
    hide_index=True, width="stretch",
)

# --- 2. Latency over time ---------------------------------------------------
st.subheader("Latency (ms)")
history = load(
    "SELECT checked_at, check_type || ' ' || target AS service, latency_ms "
    "FROM checks WHERE checked_at >= ? AND status = 'UP' AND latency_ms IS NOT NULL",
    (since,),
)
if history.empty:
    st.caption("No successful checks in this period.")
else:
    history["checked_at"] = to_local(history["checked_at"])
    chart = history.pivot_table(index="checked_at", columns="service",
                                values="latency_ms", aggfunc="mean")
    st.line_chart(chart, y_label="ms")

# --- 3. Incident history ----------------------------------------------------
st.subheader("Incident history (failed checks)")
incidents = load(
    "SELECT checked_at, check_type AS type, target, detail FROM checks "
    "WHERE status = 'DOWN' AND checked_at >= ? ORDER BY id DESC LIMIT 200",
    (since,),
)
if incidents.empty:
    st.success("No failed checks in this period.")
else:
    st.dataframe(incidents, hide_index=True, width="stretch")

# --- 4. Authentication events -----------------------------------------------
st.subheader("SSH authentication failures")
events = load(
    "SELECT event_time, event_type, username, source_ip, source_port FROM security_events "
    "ORDER BY event_time DESC LIMIT 500"
)
if events.empty:
    st.caption("No SSH authentication failures found in the logs.")
else:
    left, right = st.columns([1, 2])
    with left:
        st.markdown("**Failures by source IP**")
        top = events.groupby("source_ip").size().sort_values(ascending=False).head(10)
        st.bar_chart(top, horizontal=True, x_label="events")
    with right:
        st.markdown("**Latest events**")
        st.dataframe(events, hide_index=True, width="stretch", height=320)

# --- 5. Alerts --------------------------------------------------------------
st.subheader("Alerts")
alerts = load(
    "SELECT created_at, severity, alert_type, source, message FROM alerts "
    "ORDER BY id DESC LIMIT 200"
)
if alerts.empty:
    st.success("No alerts.")
else:
    st.dataframe(
        alerts.style.map(lambda s: "color: #b91c1c; font-weight: 600" if s == "HIGH"
                         else "color: #b45309; font-weight: 600", subset=["severity"]),
        hide_index=True, width="stretch",
    )

st.caption("NetWatch only reads logs. It does not block IPs or change system settings.")
