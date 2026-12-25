from pathlib import Path
from streamlit.testing.v1 import AppTest


DASHBOARD_PATH = str(Path(__file__).resolve().parents[1] / "app" / "dashboard" / "main.py")


def test_dashboard_loads_without_exceptions():
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=15)

    assert len(app.exception) == 0


def test_dashboard_displays_security_sections():
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=15)

    assert len(app.exception) == 0

    rendered_text = "\n".join(
        str(element.value)
        for collection in (app.markdown, app.subheader, app.title, app.caption)
        for element in collection
        if hasattr(element, "value")
    )

    expected_sections = [
        "RansomGuard Security Operations Center",
        "Security Overview",
        "Alert Severity Distribution",
        "Filesystem Activity",
        "Recent Security Alerts",
        "Recent Filesystem Events",
        "Process Activity",
        "Incident Investigation",
        "Quarantine Evidence and Integrity",
        "Detection Scan History and Signal Evidence",
    ]

    for section in expected_sections:
        assert section in rendered_text, f"Missing dashboard section: {section}"


def test_dashboard_displays_all_five_security_metrics():
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=15)

    assert len(app.exception) == 0

    metric_labels = {metric.label for metric in app.metric}

    assert {
        "File Events",
        "Total Alerts",
        "Open Alerts",
        "Open Incidents",
        "Evidence Copies",
    }.issubset(metric_labels)


def test_dashboard_renders_sidebar_configuration():
    app = AppTest.from_file(DASHBOARD_PATH).run(timeout=15)

    assert len(app.exception) == 0

    rendered_text = "\n".join(
        element.value
        for element in app.markdown
        if hasattr(element, "value")
    )

    assert "Monitoring Configuration" in rendered_text
    assert "Simulation mode" in rendered_text
    assert "Refresh interval" in rendered_text
