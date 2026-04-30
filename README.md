# Enhanced Insider Threat Detection System Using User Behavior Analysis and Unsupervised Machine Learning

This folder contains a complete web-based Insider Threat Detection System built with Python 3.10 style code, SQLite, FastAPI, HTML, CSS, JavaScript, Pandas, NumPy, PyYAML, Pydantic, and Scikit-learn.

## What The System Does

- Supports first-run admin bootstrap and role-based login for real admin and employee users.
- Accepts manual CSV or JSON log uploads.
- Accepts near real-time API log ingestion from a Python agent.
- Normalizes different log formats into one unified event schema.
- Extracts user behavior features for User Behavior Analysis (UBA).
- Trains and uses an Isolation Forest model for anomaly detection.
- Converts anomaly scores and rule signals into final insider-threat risk scores.
- Generates explainable alerts and lets admins convert them into incidents.
- Shows separate dashboards for security admins and employees.

## Architecture

1. `agent/log_agent.py`
   Reads sample host logs and POSTs them to `/api/logs/ingest`.
2. `services/log_parser.py`
   Validates incoming events with Pydantic and normalizes them into one schema.
3. `database.py`
   Stores users, raw logs, normalized logs, feature snapshots, model scores, alerts, incidents, and settings in SQLite.
4. `services/feature_extractor.py`
   Builds behavior features such as failed logins, download volume, sensitive file access, IP diversity, and unusual login time.
5. `models/anomaly_model.py`
   Trains and scores an Isolation Forest model using extracted behavior features.
6. `services/risk_engine.py`
   Combines ML anomaly score with explainable rule factors to create a 0 to 100 risk score.
7. `services/alert_engine.py`
   Generates deduplicated alerts with readable reasons.
8. `services/incident_manager.py`
   Converts alerts into incidents and tracks investigation status and notes.
9. `app.py`
   Exposes login, upload, ingest, dashboard, alerts, incidents, and training APIs and serves the frontend.

## Main Workflow

1. User logs are uploaded or ingested through the API.
2. Logs are validated and normalized.
3. Raw and normalized logs are saved in SQLite.
4. Behavioral features are extracted per user.
5. The Isolation Forest model is trained or reused.
6. New user behavior is scored for anomaly likelihood.
7. Risk score and risk level are calculated.
8. Explainable alerts are created for suspicious behavior.
9. Admin investigates alerts and converts them into incidents when needed.

## Folder Structure

```text
itds_project/
├── app.py
├── database.py
├── config.yaml
├── requirements.txt
├── README.md
├── models/
│   ├── anomaly_model.py
│   └── trained_model.pkl
├── services/
│   ├── log_parser.py
│   ├── feature_extractor.py
│   ├── risk_engine.py
│   ├── alert_engine.py
│   └── incident_manager.py
├── agent/
│   └── log_agent.py
├── database/
│   └── itds.db
├── static/
│   ├── style.css
│   ├── script.js
│   └── charts.js
├── templates/
│   ├── login.html
│   ├── admin_dashboard.html
│   ├── user_dashboard.html
│   ├── alerts.html
│   └── incidents.html
└── sample_logs/
    ├── normal_logs.csv
    ├── suspicious_logs.csv
    └── real_time_logs.json
```

## First-Run Setup

There are no seeded usernames or passwords anymore.

1. Start the backend.
2. Open the login page.
3. Create the initial administrator account from the bootstrap screen.
4. Sign in as that administrator.
5. Use the admin dashboard to create real employee and additional admin accounts.
6. Set or rotate the log-agent API key from the `Agent Configuration` panel.

## How To Run

From the `itds_project` folder:

```powershell
..\venv\Scripts\python.exe -m pip install -r requirements.txt
..\venv\Scripts\python.exe -m uvicorn app:app --host 127.0.0.1 --port 8050
```

Then open:

- Login page: [http://127.0.0.1:8050/login](http://127.0.0.1:8050/login)
- Health endpoint: [http://127.0.0.1:8050/api/health](http://127.0.0.1:8050/api/health)

## Demo Flow

1. Create the initial administrator account.
2. Sign in as that administrator.
3. Create real employee accounts from the `User Provisioning` panel.
4. Set the log-agent key from the `Agent Configuration` panel.
5. Upload real logs or use the agent to POST events to the backend.
6. Train the Isolation Forest after enough normal behavior data is stored.
7. Monitor alerts, convert them into incidents, and track investigation workflow.

## Configuration

`config.yaml` controls:

- working hours
- risk thresholds
- sensitive file keywords
- role-based access rules
- ML parameters
- the fallback agent poll interval

## Real-Time Ingestion

The agent sends JSON logs to:

- `POST /api/logs/ingest`

Headers:

- `X-Agent-Key: <your configured key>`

The backend immediately stores the events, extracts features, updates anomaly and risk scores, and refreshes admin and user dashboard data on the next frontend poll.

The preferred way to manage the agent key is now the admin dashboard, not manual file edits.
