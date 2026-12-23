from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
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
)

st.set_page_config(
    page_title="RansomGuard | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

initialize_database()

st.markdown(
    """
    <style>
    .main-title {font-size: 2.1rem; font-weight: 750;}
    .sub-title {color: #8993a4; font-size: 0.95rem;}
    div[data-testid="stMetric"] {
        background: rgba(128,128,128,0.08);
        border: 1px solid rgba(128,128,128,0.18);
        padding: 15px;
        border-radius: 10px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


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


def render_dashboard():
    try:
        data = load_dashboard_data()
    except Exception as exc:
        st.error("Unable to load dashboard data from SQLite.")
        st.exception(exc)
        return

    st.markdown(
        '<div class="main-title">🛡️ RansomGuard Security Operations Center</div>',
        unsafe_allow_html=True,
    )
    st.markdown(
        '<div class="sub-title">Real-time ransomware behavior monitoring, detection and response</div>',
        unsafe_allow_html=True,
    )

    st.caption(
        f"Last refreshed: {datetime.now(timezone.utc).astimezone().strftime('%d %b %Y, %H:%M:%S %Z')}"
        f" | Simulation mode: {CONFIG['response']['simulation_mode']}"
    )

    st.divider()

    st.subheader("Security Overview")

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

    left, right = st.columns(2)

    with left:
        st.subheader("Alert Severity Distribution")
        if data["alerts"]:
            severity_df = pd.DataFrame(data["alerts"])
            severity_counts = (
                severity_df.groupby("Severity")
                .size()
                .reset_index(name="Count")
            )
            chart = px.pie(
                severity_counts,
                names="Severity",
                values="Count",
                hole=0.55,
                title="Recorded security alerts",
            )
            st.plotly_chart(chart, use_container_width=True)
        else:
            st.info("No security alerts have been recorded yet.")

    with right:
        st.subheader("Filesystem Activity")
        if data["events"]:
            event_df = pd.DataFrame(data["events"])
            event_df["Time"] = pd.to_datetime(event_df["Time"])
            activity = (
                event_df.groupby(
                    [event_df["Time"].dt.floor("min"), "Type"]
                )
                .size()
                .reset_index(name="Events")
                .rename(columns={"Time": "Timestamp"})
            )
            chart = px.line(
                activity,
                x="Timestamp",
                y="Events",
                color="Type",
                markers=True,
                title="Recent event activity",
            )
            st.plotly_chart(chart, use_container_width=True)
        else:
            st.info("Waiting for filesystem events.")

    st.divider()

    st.subheader("Recent Security Alerts")
    if data["alerts"]:
        st.dataframe(
            pd.DataFrame(data["alerts"]),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No alerts available.")

    st.subheader("Recent Filesystem Events")
    if data["events"]:
        st.dataframe(
            pd.DataFrame(data["events"][:50]),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No filesystem events available.")

    st.divider()

    st.subheader("Process Activity")
    if data["processes"]:
        process_df = pd.DataFrame(data["processes"])
        st.dataframe(
            process_df.sort_values("CPU %", ascending=False),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No process snapshots have been recorded.")

    st.divider()

    st.subheader("Incident Investigation")
    if data["incidents"]:
        st.dataframe(
            pd.DataFrame(data["incidents"]),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No incidents have been generated.")

    st.subheader("Quarantine Evidence and Integrity")
    if data["evidence"]:
        st.dataframe(
            pd.DataFrame(data["evidence"]),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No evidence copies have been preserved.")

    st.divider()
    st.caption(
        "RansomGuard | Endpoint Behavioral Detection and Response | "
        "Evidence preservation uses non-destructive copy operations."
    )


@st.fragment(run_every=f"{CONFIG['dashboard']['refresh_seconds']}s")
def live_dashboard():
    render_dashboard()


with st.sidebar:
    st.title("🛡️ RansomGuard")
    st.caption("Security Operations Center")
    st.divider()
    st.markdown("**Monitoring Configuration**")
    st.write(
        "Monitoring:",
        "Enabled" if CONFIG["monitoring"]["enabled"] else "Disabled",
    )
    st.write(
        "Simulation mode:",
        "Enabled" if CONFIG["response"]["simulation_mode"] else "Disabled",
    )
    st.write(
        "Refresh interval:",
        f"{CONFIG['dashboard']['refresh_seconds']} seconds",
    )
    st.divider()
    st.caption("Live database-backed monitoring dashboard.")

live_dashboard()
