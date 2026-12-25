# RansomGuard

## Ransomware Detection & Response System

RansomGuard is a Python-based endpoint security project that monitors filesystem and process activity, detects suspicious ransomware-like behavior, generates alerts and incidents, and preserves evidence safely.

## Features

- Real-time file creation, modification, deletion, and rename monitoring
- Shannon entropy analysis
- Process metadata collection using psutil
- SQLite storage with SQLAlchemy
- Sliding-window behavioral detection
- Explainable threat scoring from 0 to 100
- Alert and incident generation
- SHA-256 verified evidence copying to quarantine
- FastAPI REST API
- Streamlit security dashboard with automatic refresh
- JSON and CSV report exports
- Automated tests using pytest

## Detection Signals

| Signal | Weight |
|---|---:|
| Rapid modifications | 40 |
| Mass renames | 30 |
| High entropy | 25 |
| Extension changes | 20 |
| CPU spike | 15 |
| Unknown process | 10 |

The score is capped at 100. Severity levels: Critical (80+), High (60–79), Medium (40–59), Low (below 40).

## Technology Stack

Python, Watchdog, psutil, SQLAlchemy, SQLite, PyYAML, FastAPI, Uvicorn, Streamlit, pandas, Plotly, pytest, Docker.

## Run Locally

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Start the API:

```bash
uvicorn app.api.main:app --reload
```

Start the dashboard in another terminal:

```bash
streamlit run app/dashboard/main.py
```

API documentation: http://127.0.0.1:8000/docs
Dashboard: http://localhost:8501

## Safety

Monitoring is configured for the project sandbox. Simulation mode is enabled by default. Quarantine preserves evidence by copying files; original files are not deleted or modified. Use harmless test files only.

## Configuration

Edit `config.yaml` to configure monitoring, detection thresholds, database, logging, quarantine, and dashboard refresh settings. API settings updates currently apply in memory and are not persisted to the YAML file.

## Project Structure

- `app/core/` – monitoring, configuration, runtime, and process collection
- `app/detectors/` – behavioral detection engine
- `app/database/` – database models and repository
- `app/response/` – evidence preservation
- `app/api/` – REST API
- `app/dashboard/` – Streamlit dashboard
- `app/reports/` – report generation
- `tests/` – automated tests
- `data/sandbox/` – monitored test directory
- `data/quarantine/` – preserved evidence copies

## Advanced Features

- Behavioral ransomware detection using sliding-window analysis.
- Burst modification and entropy-cluster detection.
- Explainable threat scoring and severity classification.
- MITRE ATT&CK T1486 behavioral mapping.
- Incident investigation with chronological timelines.
- JWT authentication with Admin and Analyst roles.
- Argon2 password verification and role-based access.
- Audit logging for important security operations.
- SHA-256 verified evidence preservation.
- FastAPI REST API and Streamlit dashboard.
- JSON and CSV report exports.

## API Security

The API uses JWT bearer tokens. Administrative operations require the Admin role. Analysts have restricted access. Audit logs are available to administrators.

Keep `.env` private. Never publish passwords, password hashes, or JWT secrets.

## Testing

Latest local verification:
- 131 automated tests passed.
- 93.34% total code coverage.
- Coverage enforcement threshold: 90%.

Run tests using `python -m pytest -q`.

## Docker Deployment

The project includes Dockerfile and Docker Compose configuration with three services: runtime, API, and dashboard.

Run `docker compose up -d --build` to build and start the services.

## Limitations

- Detection identifies suspicious behavior, not confirmed ransomware.
- MITRE mapping currently supports T1486 only.
- File events do not independently identify the responsible process.
- Container process monitoring is limited to processes visible inside the container.
- API settings changes are currently in-memory only.
- Use simulation mode and harmless test files.

## Screenshots & Demo

The following screenshots demonstrate the RansomGuard security dashboard, threat analytics, detection history, filesystem activity, incident investigation, incident timeline, and API documentation.

### 1. Main Security Dashboard
![Main Dashboard](screenshots/01_Main_Dashboard.png)

### 2. Threat Analytics
![Threat Analytics](screenshots/02_Threat_Analytics.png)

### 3. Detection History
![Detection History](screenshots/03_Detection_History.png)

### 4. Incident Investigation
![Incident Investigation](screenshots/04_Filesystem_Activity_Alerts.png)

### 5. Incident Investigation
![Incident Investigation](screenshots/05_Incident_Investigation.png)

### 6. Incident Timeline
![MITRE ATT&CK](screenshots/06_Incident_Timeline.png)

### 7. REST API Documentation
![API Documentation](screenshots/07_API_Documentation.png)

### 8. GitHub Repository
![GitHub Repository](screenshots/08_GitHub_Repository.png)

## Author

Pampari Nandini

GitHub: https://github.com/PampariNandini
