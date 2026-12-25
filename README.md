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

## Testing

Run the test suite:

```bash
python -m pytest tests -q
```

Run coverage:

```bash
python -m pytest tests --cov=app --cov-report=term-missing
```

Latest recorded test result: 81 passed, with approximately 92% overall coverage.

## Docker

Dockerfile and Compose configuration are included. Docker deployment was verified on 25 December 2026.

The runtime, API, and dashboard services were running. The API health endpoint returned `healthy`, and the Streamlit dashboard health endpoint returned `ok`.

Verify the deployment with:

```bash
docker compose ps
curl -fsS http://localhost:8000/health
curl -fsS http://localhost:8501/_stcore/health
```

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
