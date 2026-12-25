from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from sqlalchemy import func, select

from app.core.config import CONFIG
from app.database.connection import SessionLocal, initialize_database
from app.database.models import (
    FileEvent,
    Incident,
    ProcessRecord,
    QuarantineEvidence,
    SecurityAlert,
    DetectionScan,
)

# ---------------------------------------------------------
# PAGE CONFIGURATION
# ---------------------------------------------------------

st.set_page_config(
    page_title="RansomGuard | SOC Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

initialize_database()

# ---------------------------------------------------------
# PROFESSIONAL SOC DESIGN
# ---------------------------------------------------------

st.markdown(
    """
    <style>

    /* RansomGuard sidebar visibility fix */
    section[data-testid="stSidebar"] {
        background: #0b1220 !important;
        border-right: 1px solid #263449 !important;
    }

    section[data-testid="stSidebar"] * {
        color: #e2e8f0;
    }

    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3,
    section[data-testid="stSidebar"] strong,
    section[data-testid="stSidebar"] label {
        color: #f8fafc !important;
    }

    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] span,
    section[data-testid="stSidebar"] small,
    section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] {
        color: #cbd5e1 !important;
    }

    section[data-testid="stSidebar"] [data-testid="stMetric"] {
        background: #111c2e !important;
        border: 1px solid #263449 !important;
        border-radius: 10px !important;
    }

    section[data-testid="stSidebar"] hr {
        border-color: #334155 !important;
    }

    :root {
        --rg-bg: #080e1a;
        --rg-panel: #111c2d;
        --rg-panel-light: #17263b;
        --rg-border: rgba(120, 160, 210, 0.18);
        --rg-cyan: #22d3ee;
        --rg-blue: #3b82f6;
        --rg-red: #f05265;
        --rg-green: #22c55e;
        --rg-text: #e5edf8;
        --rg-muted: #8fa3bd;
    }

    .stApp {
        background:
            radial-gradient(ellipse at 10% 0%, #142642 0%, transparent 38%),
            linear-gradient(145deg, #080e1a, #0b1422 55%, #101c30);
        color: var(--rg-text);
    }

    [data-testid="stHeader"] {
        background: rgba(8, 14, 26, 0.85);
    }

    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #101d30, #0a1220);
        border-right: 1px solid var(--rg-border);
    }

    [data-testid="stSidebar"] * {
        color: var(--rg-text);
    }

    .block-container {
        padding-top: 0.65rem !important;
        padding-bottom: 0.65rem !important;
        max-width: 1700px;
    }

    /* Reduce unnecessary Streamlit vertical and horizontal gaps. */
    .main .block-container [data-testid="stVerticalBlock"] {
        gap: 0.55rem !important;
    }

    .main .block-container [data-testid="stHorizontalBlock"] {
        gap: 0.75rem !important;
    }

    .main .block-container hr {
        margin: 0.25rem 0 !important;
    }

    .main .block-container [data-testid="stElementContainer"] {
        margin-bottom: 0 !important;
    }

    .rg-brand {
        font-size: 2.15rem;
        font-weight: 850;
        letter-spacing: -1px;
        color: #f1f7ff;
        margin-bottom: 0;
    }

    .rg-brand span {
        color: var(--rg-cyan);
    }

    .rg-subtitle {
        color: var(--rg-muted);
        font-size: 0.96rem;
        margin-top: 4px;
        margin-bottom: 16px;
    }

    .rg-statusbar {
        display: flex;
        flex-wrap: wrap;
        gap: 12px;
        align-items: center;
        padding: 12px 16px;
        margin: 7px 0 12px 0;
        border: 1px solid var(--rg-border);
        border-radius: 12px;
        background: rgba(17, 28, 45, 0.85);
        color: #b9c9dc;
        font-size: 0.84rem;
    }

    .rg-live {
        color: #4ade80;
        font-weight: 750;
    }

    .rg-simulation {
        color: #fbbf24;
        font-weight: 750;
    }

    .rg-section {
        font-size: 1.12rem;
        font-weight: 750;
        color: #e9f3ff;
        padding-bottom: 6px;
        border-bottom: 1px solid var(--rg-border);
        margin-top: 4px;
    }

    [data-testid="stMetric"] {
        background: linear-gradient(145deg, #172941, #101c2e);
        border: 1px solid rgba(65, 155, 205, 0.24);
        border-radius: 13px;
        padding: 11px 13px 9px 13px;
        box-shadow: 0 7px 24px rgba(0, 0, 0, 0.16);
        min-height: 92px;
    }

    [data-testid="stMetricLabel"] {
        color: #a9bdd5 !important;
        font-size: 0.82rem !important;
    }

    [data-testid="stMetricValue"] {
        color: #f2f8ff !important;
        font-weight: 800 !important;
    }

    [data-testid="stMetricDelta"] {
        color: var(--rg-cyan) !important;
    }

    [data-testid="stVerticalBlockBorderWrapper"] {
        border-color: var(--rg-border) !important;
        border-radius: 13px;
    }

    div[data-testid="stPlotlyChart"],
    div[data-testid="stDataFrame"] {
        border: 1px solid var(--rg-border);
        border-radius: 12px;
        overflow: hidden;
        background: rgba(17, 28, 45, 0.55);
        padding: 5px;
    }

    div[data-testid="stSelectbox"] label,
    div[data-testid="stMultiSelect"] label {
        color: #b8cbe0;
    }

    .rg-footer {
        text-align: center;
        color: #8296b0;
        font-size: 0.78rem;
        padding: 10px 5px 4px 5px;
        border-top: 1px solid var(--rg-border);
        margin-top: 25px;
    }

    .rg-empty {
        background: rgba(23, 38, 59, 0.7);
        border: 1px dashed rgba(120, 160, 210, 0.3);
        border-radius: 12px;
        padding: 12px;
        color: #a9bdd5;
        text-align: center;
    }

    h1, h2, h3 {
        color: #eaf3ff !important;
    }


    /* FORCE SIDEBAR TEXT VISIBILITY */
    section[data-testid="stSidebar"] {
        background-color: #0b1220 !important;
        color: #f8fafc !important;
    }

    section[data-testid="stSidebar"] *,
    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] span,
    section[data-testid="stSidebar"] div,
    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] strong,
    section[data-testid="stSidebar"] b,
    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3,
    section[data-testid="stSidebar"] small {
        color: #e2e8f0 !important;
        -webkit-text-fill-color: #e2e8f0 !important;
    }

    section[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] *,
    section[data-testid="stSidebar"] [data-testid="stWidgetLabel"] *,
    section[data-testid="stSidebar"] [data-testid="stCaptionContainer"] * {
        color: #f1f5f9 !important;
        -webkit-text-fill-color: #f1f5f9 !important;
    }

    section[data-testid="stSidebar"] strong,
    section[data-testid="stSidebar"] b {
        color: #ffffff !important;
        -webkit-text-fill-color: #ffffff !important;
        font-weight: 700 !important;
    }

    section[data-testid="stSidebar"] hr {
        border-color: #334155 !important;
    }
    /* END SIDEBAR TEXT VISIBILITY */


    /* RANSOMGUARD SIDEBAR COMPONENT CONTRAST FIX */

    /* Success, warning and information notification boxes */
    section[data-testid="stSidebar"] [data-testid="stAlert"] {
        background: #17263b !important;
        border: 1px solid #38516e !important;
        border-radius: 10px !important;
        color: #f1f5f9 !important;
    }

    section[data-testid="stSidebar"] [data-testid="stAlert"] *,
    section[data-testid="stSidebar"] [data-testid="stAlert"] p,
    section[data-testid="stSidebar"] [data-testid="stAlert"] span,
    section[data-testid="stSidebar"] [data-testid="stAlert"] div {
        color: #f1f5f9 !important;
        -webkit-text-fill-color: #f1f5f9 !important;
    }

    /* Number inputs and other sidebar input controls */
    section[data-testid="stSidebar"] input,
    section[data-testid="stSidebar"] textarea,
    section[data-testid="stSidebar"] [data-baseweb="input"] input {
        background-color: #17263b !important;
        color: #ffffff !important;
        -webkit-text-fill-color: #ffffff !important;
        border: 1px solid #526780 !important;
        border-radius: 6px !important;
    }

    section[data-testid="stSidebar"] [data-testid="stNumberInput"] button {
        background: #263b55 !important;
        color: #ffffff !important;
        border: 1px solid #526780 !important;
    }

    section[data-testid="stSidebar"] [data-testid="stNumberInput"] button svg {
        fill: #ffffff !important;
        color: #ffffff !important;
    }

    /* Select boxes */
    section[data-testid="stSidebar"] [data-baseweb="select"] > div {
        background-color: #17263b !important;
        color: #ffffff !important;
        border-color: #526780 !important;
    }

    section[data-testid="stSidebar"] [data-baseweb="select"] * {
        color: #ffffff !important;
        -webkit-text-fill-color: #ffffff !important;
    }

</style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------
# DATABASE DATA COLLECTION
# ---------------------------------------------------------

def load_dashboard_data():
    with SessionLocal() as db:
        total_events = db.scalar(
            select(func.count()).select_from(FileEvent)
        ) or 0

        total_alerts = db.scalar(
            select(func.count()).select_from(SecurityAlert)
        ) or 0

        open_alerts = db.scalar(
            select(func.count()).select_from(SecurityAlert)
            .where(SecurityAlert.status == "open")
        ) or 0

        open_incidents = db.scalar(
            select(func.count()).select_from(Incident)
            .where(Incident.status == "open")
        ) or 0

        total_evidence = db.scalar(
            select(func.count()).select_from(QuarantineEvidence)
        ) or 0

        events = db.scalars(
            select(FileEvent)
            .order_by(FileEvent.timestamp.desc())
            .limit(200)
        ).all()

        alerts = db.scalars(
            select(SecurityAlert)
            .order_by(SecurityAlert.timestamp.desc())
            .limit(100)
        ).all()

        incidents = db.scalars(
            select(Incident)
            .order_by(Incident.created_at.desc())
            .limit(100)
        ).all()

        evidence = db.scalars(
            select(QuarantineEvidence)
            .order_by(QuarantineEvidence.created_at.desc())
            .limit(100)
        ).all()

        processes = db.scalars(
            select(ProcessRecord)
            .order_by(ProcessRecord.timestamp.desc())
            .limit(200)
        ).all()

        scans = db.scalars(
            select(DetectionScan)
            .order_by(DetectionScan.timestamp.desc())
            .limit(50)
        ).all()

        latest_processes = {}
        for process in processes:
            if process.pid not in latest_processes:
                latest_processes[process.pid] = process

        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "open_incidents": open_incidents,
            "total_evidence": total_evidence,
            "events": [
                {
                    "ID": item.id,
                    "Type": item.event_type,
                    "Source": item.source_path,
                    "Destination": item.destination_path or "-",
                    "Entropy": item.entropy,
                    "Time": item.timestamp,
                }
                for item in events
            ],
            "alerts": [
                {
                    "ID": item.id,
                    "Title": item.title,
                    "Description": item.description,
                    "Score": item.threat_score,
                    "Severity": item.severity,
                    "Status": item.status,
                    "Time": item.timestamp,
                    "Incident ID": item.incident_id,
                }
                for item in alerts
            ],
            "incidents": [
                {
                    "ID": item.id,
                    "Title": item.title,
                    "Description": item.description,
                    "Severity": item.severity,
                    "Score": item.threat_score,
                    "Status": item.status,
                    "Created": item.created_at,
                    "Resolved": item.resolved_at,
                }
                for item in incidents
            ],
            "evidence": [
                {
                    "ID": item.id,
                    "Incident ID": item.incident_id,
                    "Original File": item.original_path,
                    "Evidence Copy": item.quarantine_path,
                    "SHA-256": item.sha256,
                    "Size (bytes)": item.file_size,
                    "Simulation Mode": item.simulation_mode,
                    "Created": item.created_at,
                }
                for item in evidence
            ],
            "scans": [
                {
                    "Scan ID": item.id,
                    "Incident ID": item.incident_id,
                    "Time": item.timestamp,
                    "Threat Score": item.threat_score,
                    "Severity": item.severity,
                    "Events": item.event_count,
                    "Modifications": item.modified_count,
                    "Renames": item.rename_count,
                    "Processes": item.process_count,
                    "Signals": len(item.signals),
                    "Alert Created": item.alert_created,
                    "Incident Created": item.incident_created,
                }
                for item in scans
            ],
            "scan_signals": [
                {
                    "Scan ID": item.id,
                    "Signal": signal.signal_name,
                    "Weight": signal.weight,
                    "Observed": signal.observed_value,
                    "Threshold": signal.threshold_value,
                    "Evidence": signal.evidence,
                }
                for item in scans
                for signal in item.signals
            ],
            "processes": [
                {
                    "PID": item.pid,
                    "Process": item.process_name,
                    "Executable": item.executable_path or "Unavailable",
                    "CPU %": round(item.cpu_percent, 2),
                    "Memory %": round(item.memory_percent, 2),
                    "Last Seen": item.timestamp,
                }
                for item in latest_processes.values()
            ],
        }


# ---------------------------------------------------------
# CHART THEME
# ---------------------------------------------------------

def style_chart(fig, height=340):
    fig.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(
            family="Arial, sans-serif",
            color="#d9e8f8",
            size=12,
        ),
        margin=dict(l=15, r=15, t=48, b=15),
        legend=dict(
            bgcolor="rgba(0,0,0,0)",
            orientation="h",
            y=-0.2,
        ),
        title=dict(
            font=dict(size=14, color="#dcecff"),
            x=0.02,
        ),
    )
    return fig


# ---------------------------------------------------------
# DASHBOARD RENDERING
# ---------------------------------------------------------

def render_dashboard():
    try:
        data = load_dashboard_data()
    except Exception as exc:
        st.error("Unable to load dashboard data from SQLite.")
        st.exception(exc)
        return

    # HEADER
    st.markdown(
        '<div class="rg-brand">🛡️ Ransom<span>Guard</span></div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="rg-subtitle">'
        'SECURITY OPERATIONS CENTER &nbsp;|&nbsp; '
        'Endpoint Behavioral Detection and Response'
        '</div>',
        unsafe_allow_html=True,
    )

    current_time = datetime.now(timezone.utc).astimezone().strftime(
        "%d %b %Y, %H:%M:%S %Z"
    )

    monitoring_status = (
        "ACTIVE" if CONFIG["monitoring"]["enabled"] else "DISABLED"
    )
    simulation_status = CONFIG["response"]["simulation_mode"]

    st.markdown(
        f"""
        <div class="rg-statusbar">
            <span>● <span class="rg-live">MONITORING {monitoring_status}</span></span>
            <span>│</span>
            <span>◷ Last refreshed: {current_time}</span>
            <span>│</span>
            <span>Simulation:
                <span class="rg-simulation">
                    {"ENABLED" if simulation_status else "DISABLED"}
                </span>
            </span>
            <span>│</span>
            <span>Refresh: {CONFIG["dashboard"]["refresh_seconds"]} sec</span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # SECURITY OVERVIEW
    st.markdown(
        '<div class="rg-section">◈ Security Overview</div>',
        unsafe_allow_html=True,
    )

    columns = st.columns(5)
    metrics = [
        ("File Events", data["total_events"]),
        ("Total Alerts", data["total_alerts"]),
        ("Open Alerts", data["open_alerts"]),
        ("Open Incidents", data["open_incidents"]),
        ("Evidence Copies", data["total_evidence"]),
    ]

    for column, (label, value) in zip(columns, metrics):
        column.metric(label, value)

    st.divider()

    # THREAT ANALYTICS
    st.markdown(
        '<div class="rg-section">◈ Threat Intelligence & Analytics</div>',
        unsafe_allow_html=True,
    )

    left, right = st.columns([1, 1.5])

    with left:
        st.subheader("MITRE ATT&CK Coverage")
        from app.detectors.mitre_mapper import map_signals
        mitre_signal_names = [
            item["Signal"] for item in data.get("scan_signals", [])
        ]
        mitre_mappings = map_signals(mitre_signal_names)
        if mitre_mappings:
            mitre_rows = [
                {
                    "Technique": item["technique_id"],
                    "Name": item["name"],
                    "Tactic": item["tactic"],
                    "Matched Signals": ", ".join(item["matched_signals"]),
                    "Signal Matches": item["match_count"],
                    "Confidence": item["confidence"],
                }
                for item in mitre_mappings
            ]
            st.metric("Observed ATT&CK Techniques", len(mitre_mappings))
            st.dataframe(
                pd.DataFrame(mitre_rows),
                use_container_width=True,
                hide_index=True,
            )
            st.caption(
                "Behavioral associations only; mappings do not confirm "
                "malicious activity or adversary attribution."
            )
        else:
            st.info("No ATT&CK techniques mapped yet. Run a detection scan first.")

        st.subheader("Threat Score")

        if data["alerts"]:
            latest_score = max(
                0,
                min(100, int(data["alerts"][0]["Score"] or 0)),
            )
        else:
            latest_score = 0

        gauge_color = (
            "#22c55e" if latest_score < 40
            else "#fbbf24" if latest_score < 60
            else "#f97316" if latest_score < 80
            else "#f05265"
        )

        gauge = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=latest_score,
                number={
                    "suffix": "/100",
                    "font": {"size": 34, "color": "#eef6ff"},
                },
                title={
                    "text": "Latest recorded alert score",
                    "font": {"size": 13, "color": "#a9bdd5"},
                },
                gauge={
                    "axis": {
                        "range": [0, 100],
                        "tickcolor": "#a9bdd5",
                        "tickfont": {"color": "#a9bdd5"},
                    },
                    "bar": {"color": gauge_color},
                    "bgcolor": "#17263b",
                    "borderwidth": 0,
                    "steps": [
                        {"range": [0, 40], "color": "#153b34"},
                        {"range": [40, 60], "color": "#594a22"},
                        {"range": [60, 80], "color": "#633a24"},
                        {"range": [80, 100], "color": "#602a37"},
                    ],
                },
            )
        )

        style_chart(gauge, 235)
        gauge.update_layout(margin=dict(l=18, r=18, t=45, b=5))
        st.plotly_chart(gauge, width="stretch")

        st.caption(
            "Score is derived from the most recently recorded alert. "
            "No alert is represented as zero."
        )

    with right:
        st.subheader("Alert Severity Distribution")

        if data["alerts"]:
            severity_df = pd.DataFrame(data["alerts"])
            severity_counts = (
                severity_df.groupby("Severity")
                .size()
                .reset_index(name="Count")
            )

            severity_colors = {
                "critical": "#f05265",
                "high": "#f97316",
                "medium": "#fbbf24",
                "low": "#22c55e",
            }

            chart = px.pie(
                severity_counts,
                names="Severity",
                values="Count",
                hole=0.62,
                color="Severity",
                color_discrete_map=severity_colors,
                title="Recorded security alerts",
            )
            chart.update_traces(
                textposition="inside",
                textinfo="label+value",
                marker=dict(line=dict(color="#101c2e", width=3)),
            )
            style_chart(chart, 265)
            st.plotly_chart(chart, width="stretch")
        else:
            st.markdown(
                '<div class="rg-empty">No security alerts recorded yet.</div>',
                unsafe_allow_html=True,
            )

    # DETECTION SCAN HISTORY
    st.markdown(
        '<div class="rg-section">◈ Detection Scan History and Signal Evidence</div>',
        unsafe_allow_html=True,
    )

    if data["scans"]:
        st.caption(
            f'{len(data["scans"])} most recent persisted behavioral scans.'
        )
        st.dataframe(
            pd.DataFrame(data["scans"]),
            width="stretch",
            hide_index=True,
        )

        if data["scan_signals"]:
            with st.expander("Inspect explainable detection signals"):
                st.dataframe(
                    pd.DataFrame(data["scan_signals"]),
                    width="stretch",
                    hide_index=True,
                )
        else:
            st.info("Recorded scans contain no triggered detection signals.")
    else:
        st.info("No manual detection scans have been recorded yet.")

    # FILESYSTEM ACTIVITY
    st.markdown(
        '<div class="rg-section">◈ Filesystem Activity</div>',
        unsafe_allow_html=True,
    )

    if data["events"]:
        event_df = pd.DataFrame(data["events"])
        event_df["Time"] = pd.to_datetime(event_df["Time"])

        activity = (
            event_df.groupby(
                [event_df["Time"].dt.floor("min"), "Type"]
            )
            .size()
            .reset_index(name="Events")
        )
        activity.columns = ["Timestamp", "Type", "Events"]

        chart = px.area(
            activity.sort_values("Timestamp"),
            x="Timestamp",
            y="Events",
            color="Type",
            markers=True,
            title="Filesystem activity over time",
            color_discrete_sequence=[
                "#22d3ee",
                "#3b82f6",
                "#f05265",
                "#fbbf24",
                "#a78bfa",
            ],
        )
        style_chart(chart, 265)
        chart.update_layout(
            xaxis_title="Time",
            yaxis_title="Recorded events",
            hovermode="x unified",
        )
        st.plotly_chart(chart, width="stretch")
    else:
        st.info("Waiting for filesystem activity.")

    # ALERT INVESTIGATION
    st.markdown(
        '<div class="rg-section">◈ Recent Security Alerts</div>',
        unsafe_allow_html=True,
    )

    if data["alerts"]:
        alert_df = pd.DataFrame(data["alerts"])

        filter_col1, filter_col2 = st.columns(2)

        with filter_col1:
            severity_options = ["All"] + sorted(
                alert_df["Severity"].dropna().unique().tolist()
            )
            selected_severity = st.selectbox(
                "Filter by severity",
                severity_options,
                key="alert_severity_filter",
            )

        with filter_col2:
            status_options = ["All"] + sorted(
                alert_df["Status"].dropna().unique().tolist()
            )
            selected_status = st.selectbox(
                "Filter by status",
                status_options,
                key="alert_status_filter",
            )

        filtered_alerts = alert_df.copy()

        if selected_severity != "All":
            filtered_alerts = filtered_alerts[
                filtered_alerts["Severity"] == selected_severity
            ]

        if selected_status != "All":
            filtered_alerts = filtered_alerts[
                filtered_alerts["Status"] == selected_status
            ]

        st.caption(f"Showing {len(filtered_alerts)} matching alerts.")

        st.dataframe(
            filtered_alerts.drop(columns=["Description"]),
            width="stretch",
            hide_index=True,
        )

        with st.expander("Inspect latest alert details"):
            latest_alert = data["alerts"][0]
            st.write("**Alert:**", latest_alert["Title"])
            st.write("**Severity:**", latest_alert["Severity"])
            st.write("**Threat score:**", latest_alert["Score"])
            st.write("**Status:**", latest_alert["Status"])
            st.write(
                "**Description:**",
                latest_alert["Description"] or "No description recorded.",
            )
    else:
        st.info("No security alerts available.")

    # FILESYSTEM EVENT INVESTIGATION
    st.markdown(
        '<div class="rg-section">◈ Recent Filesystem Events</div>',
        unsafe_allow_html=True,
    )

    if data["events"]:
        event_df = pd.DataFrame(data["events"])

        event_types = ["All"] + sorted(
            event_df["Type"].dropna().unique().tolist()
        )

        selected_event_type = st.selectbox(
            "Filter filesystem event type",
            event_types,
            key="filesystem_event_filter",
        )

        if selected_event_type != "All":
            event_df = event_df[
                event_df["Type"] == selected_event_type
            ]

        st.dataframe(
            event_df.head(50),
            width="stretch",
            hide_index=True,
        )
    else:
        st.info("No filesystem events available.")

    # PROCESS MONITORING
    st.markdown(
        '<div class="rg-section">◈ Process Activity</div>',
        unsafe_allow_html=True,
    )

    if data["processes"]:
        process_df = pd.DataFrame(data["processes"])

        process_df = process_df.sort_values(
            "CPU %",
            ascending=False,
        )

        process_left, process_right = st.columns([1.3, 1])

        with process_left:
            st.dataframe(
                process_df,
                width="stretch",
                hide_index=True,
            )

        with process_right:
            top_processes = process_df.head(10)

            process_chart = px.bar(
                top_processes,
                x="CPU %",
                y="Process",
                orientation="h",
                title="Top processes by recorded CPU usage",
                color="CPU %",
                color_continuous_scale=["#22d3ee", "#3b82f6", "#f05265"],
            )
            process_chart.update_layout(
                yaxis={"categoryorder": "total ascending"},
                coloraxis_showscale=False,
            )
            style_chart(process_chart, 270)
            st.plotly_chart(process_chart, width="stretch")
    else:
        st.info("No process snapshots have been recorded.")

    # INCIDENT RESPONSE
    st.markdown(
        '<div class="rg-section">◈ Incident Investigation</div>',
        unsafe_allow_html=True,
    )

    if data["incidents"]:
        incident_df = pd.DataFrame(data["incidents"])
        st.dataframe(
            incident_df,
            width="stretch",
            hide_index=True,
        )

        incident_ids = [item["ID"] for item in data["incidents"]]

        selected_incident_id = st.selectbox(
            "Select incident to investigate",
            options=incident_ids,
            format_func=lambda value: next(
                (
                    f"#{item['ID']} — {item['Title']} "
                    f"({item['Severity']})"
                    for item in data["incidents"]
                    if item["ID"] == value
                ),
                f"Incident #{value}",
            ),
            key="incident_investigation_selector",
        )

        selected_incident = next(
            item for item in data["incidents"]
            if item["ID"] == selected_incident_id
        )

        linked_alerts = [
            item for item in data["alerts"]
            if item["Incident ID"] == selected_incident_id
        ]

        linked_scans = [
            item for item in data["scans"]
            if item["Incident ID"] == selected_incident_id
        ]

        linked_evidence = [
            item for item in data["evidence"]
            if item["Incident ID"] == selected_incident_id
        ]

        incident_created = selected_incident["Created"]
        incident_resolved = selected_incident["Resolved"] or datetime.now(timezone.utc)

        def normalize_incident_time(value):
            if value.tzinfo is None:
                return value.replace(tzinfo=timezone.utc)
            return value

        start_time = normalize_incident_time(incident_created)
        end_time = normalize_incident_time(incident_resolved)

        correlated_events = []
        for event in data["events"]:
            event_time = normalize_incident_time(event["Time"])
            if start_time <= event_time <= end_time:
                correlated_events.append(event)

        st.markdown("### Selected Incident Overview")
        st.caption(selected_incident["Description"])

        metric_columns = st.columns(5)
        metric_columns[0].metric("Severity", selected_incident["Severity"])
        metric_columns[1].metric("Threat Score", selected_incident["Score"])
        metric_columns[2].metric("Linked Alerts", len(linked_alerts))
        metric_columns[3].metric("Detection Scans", len(linked_scans))
        metric_columns[4].metric("Evidence Copies", len(linked_evidence))

        st.markdown("### Incident Investigation Timeline")

        timeline = []

        for item in linked_alerts:
            timeline.append({
                "Time": item["Time"],
                "Event": "Security Alert",
                "Source": "SecurityAlert",
                "Correlation": "Directly linked",
                "Details": item["Title"],
                "Severity": item["Severity"],
                "Record ID": item["ID"],
            })

        for item in linked_scans:
            timeline.append({
                "Time": item["Time"],
                "Event": "Detection Scan",
                "Source": "DetectionScan",
                "Correlation": "Directly linked",
                "Details": (
                    f"Score {item['Threat Score']}; "
                    f"{item['Events']} events; "
                    f"{item['Signals']} signals"
                ),
                "Severity": item["Severity"],
                "Record ID": item["Scan ID"],
            })

        for item in correlated_events:
            timeline.append({
                "Time": item["Time"],
                "Event": "Filesystem Activity",
                "Source": "FileEvent",
                "Correlation": "Time-correlated",
                "Details": f"{item['Type']}: {item['Source']}",
                "Severity": "-",
                "Record ID": item["ID"],
            })

        for item in linked_evidence:
            timeline.append({
                "Time": item["Created"],
                "Event": "Evidence Preserved",
                "Source": "QuarantineEvidence",
                "Correlation": "Directly linked",
                "Details": (
                    f"{item['Original File']} | "
                    f"SHA-256: {item['SHA-256']}"
                ),
                "Severity": "-",
                "Record ID": item["ID"],
            })

        timeline.sort(
            key=lambda item: normalize_incident_time(item["Time"])
        )

        if timeline:
            st.dataframe(
                pd.DataFrame(timeline),
                width="stretch",
                hide_index=True,
            )
        else:
            st.info("No investigation timeline records are available yet.")

        st.caption(
            "Directly linked records have an explicit incident association. "
            "Time-correlated filesystem events fall within the incident "
            "window; temporal proximity does not prove causation."
        )

        st.markdown("### Detection Signal Evidence")

        if linked_scans:
            linked_scan_ids = {
                item["Scan ID"] for item in linked_scans
            }
            linked_signals = [
                item for item in data["scan_signals"]
                if item["Scan ID"] in linked_scan_ids
            ]

            if linked_signals:
                st.dataframe(
                    pd.DataFrame(linked_signals),
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.info("No detection signals were recorded for this incident.")
        else:
            st.info("No detection scans are directly linked to this incident.")

    else:
        st.info("No incidents have been generated.")

    # EVIDENCE INTEGRITY
    st.markdown(
        '<div class="rg-section">◈ Quarantine Evidence and Integrity</div>',
        unsafe_allow_html=True,
    )

    if data["evidence"]:
        evidence_df = pd.DataFrame(data["evidence"])

        st.dataframe(
            evidence_df,
            width="stretch",
            hide_index=True,
        )

        st.caption(
            "Evidence copies include SHA-256 integrity hashes. "
            "Original files are preserved."
        )
    else:
        st.info("No evidence copies have been preserved.")

    # FOOTER
    st.markdown(
        """
        <div class="rg-footer">
            RansomGuard | Endpoint Behavioral Detection & Response<br>
            Database-backed monitoring · Explainable threat scoring ·
            Non-destructive evidence preservation
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------
# SIDEBAR
# ---------------------------------------------------------

with st.sidebar:
    from html import escape

    st.markdown("## 🛡️ RansomGuard Security Operations Center")
    st.caption("SOC COMMAND CENTER")
    st.divider()

    st.markdown("### ◈ System Status")

    status_text = (
        "● MONITORING ENABLED"
        if CONFIG["monitoring"]["enabled"]
        else "● MONITORING DISABLED"
    )
    status_color = "#34d399" if CONFIG["monitoring"]["enabled"] else "#f87171"

    st.markdown(
        f"""
        <div style="
            background:#14263b;
            border:1px solid #29435e;
            border-left:4px solid {status_color};
            border-radius:9px;
            padding:14px;
            margin:8px 0 12px 0;
            color:#f8fafc !important;
            font-weight:700;
            ">
            <span style="color:{status_color} !important;">
                {status_text}
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )

    simulation_text = (
        "ENABLED" if CONFIG["response"]["simulation_mode"] else "DISABLED"
    )

    st.markdown(
        f"""
        <div style="
            background:#14263b;
            border:1px solid #29435e;
            border-radius:9px;
            padding:12px;
            margin-bottom:10px;
            color:#f8fafc !important;
            ">
            <div style="color:#94a3b8 !important;font-size:12px;">
                Simulation mode
            </div>
            <div style="color:#34d399 !important;font-size:17px;font-weight:700;">
                {simulation_text}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if CONFIG["response"]["simulation_mode"]:
        st.markdown(
            """
            <div style="
                background:#263044;
                border:1px solid #8b7040;
                border-radius:9px;
                padding:12px;
                margin-bottom:12px;
                color:#fff1c2 !important;
                font-size:13px;
                line-height:1.5;
                ">
                Evidence is copied safely; original files are preserved.
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.divider()
    st.markdown("### ◈ Monitoring Configuration")

    def sidebar_row(label, value):
        return f"""
        <div style="
            display:flex;
            justify-content:space-between;
            align-items:center;
            gap:8px;
            background:#14263b;
            border:1px solid #263d56;
            border-radius:7px;
            padding:10px;
            margin:6px 0;
            ">
            <span style="color:#cbd5e1 !important;font-size:13px;">
                {escape(str(label))}
            </span>
            <strong style="
                color:#ffffff !important;
                font-size:13px;
                text-align:right;
                ">
                {escape(str(value))}
            </strong>
        </div>
        """

    monitoring_rows = [
        ("Watch directory", CONFIG["monitoring"]["watch_directory"]),
        ("Detection window", f'{CONFIG["detection"]["sliding_window_seconds"]} seconds'),
        ("Analysis interval", f'{CONFIG["detection"]["analysis_interval_seconds"]} seconds'),
        ("Process snapshot", f'{CONFIG["monitoring"]["process_snapshot_seconds"]} seconds'),
        ("Refresh interval", f'{CONFIG["dashboard"]["refresh_seconds"]} seconds'),
    ]

    st.markdown(
        "".join(sidebar_row(label, value) for label, value in monitoring_rows),
        unsafe_allow_html=True,
    )

    st.divider()
    st.markdown("### ◈ Detection Thresholds")

    threshold_rows = [
        ("Rapid modifications", CONFIG["detection"]["rapid_modification_threshold"]),
        ("Mass renames", CONFIG["detection"]["mass_rename_threshold"]),
        ("High entropy", CONFIG["detection"]["high_entropy_threshold"]),
        ("Critical score", CONFIG["detection"]["critical_score_threshold"]),
    ]

    st.markdown(
        "".join(sidebar_row(label, value) for label, value in threshold_rows),
        unsafe_allow_html=True,
    )

    st.divider()
    st.caption("RansomGuard v1.0.0")
    st.caption("Endpoint Security Monitoring")


# AUTOMATIC REFRESH
# ---------------------------------------------------------

@st.fragment(
    run_every=f"{CONFIG['dashboard']['refresh_seconds']}s"
)
def live_dashboard():
    render_dashboard()


live_dashboard()
