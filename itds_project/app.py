"""
Enhanced Insider Threat Detection System (ITDS)

This FastAPI application provides:
- dual login for admin and employee users
- manual log upload and real-time log ingestion API
- Pydantic-based normalization
- feature extraction and Isolation Forest scoring
- explainable alerts and incident management
- professional HTML/CSS/JavaScript dashboards
"""
from __future__ import annotations

import json
import secrets
from dataclasses import asdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
import yaml
from fastapi import Depends, FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from database import DatabaseManager
from models.anomaly_model import IsolationForestService
from services.alert_engine import AlertEngine
from services.feature_extractor import FeatureExtractorService
from services.incident_manager import IncidentManager
from services.log_parser import LogParserService
from services.risk_engine import RiskEngine


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"
CONFIG_PATH = BASE_DIR / "config.yaml"
MODEL_PATH = BASE_DIR / "models" / "trained_model.pkl"


def load_config() -> Dict[str, Any]:
    with open(CONFIG_PATH, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


CONFIG = load_config()
DATABASE_PATH = BASE_DIR / CONFIG["database"]["path"]
db = DatabaseManager(str(DATABASE_PATH))
parser_service = LogParserService(CONFIG)
feature_service = FeatureExtractorService(CONFIG)
model_service = IsolationForestService(str(MODEL_PATH), CONFIG)
risk_engine = RiskEngine(CONFIG)
alert_engine = AlertEngine(db, CONFIG)
incident_manager = IncidentManager(db)
SESSIONS: Dict[str, Dict[str, Any]] = {}


app = FastAPI(title=CONFIG["app"]["title"], version="1.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class LoginRequest(BaseModel):
    username: str
    password: str


class BootstrapAdminRequest(BaseModel):
    username: str
    password: str
    department: Optional[str] = None


class UserCreateRequest(BaseModel):
    username: str
    password: str
    role: str = "employee"
    department: Optional[str] = None


class AgentSettingsUpdateRequest(BaseModel):
    api_key: str


class AlertStatusRequest(BaseModel):
    status: str


class IncidentCreateRequest(BaseModel):
    note: Optional[str] = ""


class IncidentUpdateRequest(BaseModel):
    status: Optional[str] = None
    note: Optional[str] = None
    resolution_notes: Optional[str] = None


def _page(name: str) -> FileResponse:
    return FileResponse(TEMPLATES_DIR / name)


def _session_timeout() -> timedelta:
    return timedelta(minutes=int(CONFIG["auth"]["session_timeout_minutes"]))


def _bootstrap_status() -> Dict[str, Any]:
    user_count = db.count_table("users")
    admin_count = db.count_users_by_role("admin")
    return {
        "bootstrap_required": admin_count == 0,
        "user_count": user_count,
        "admin_count": admin_count,
    }


def _is_placeholder_agent_key(value: Optional[str]) -> bool:
    candidate = (value or "").strip().lower()
    return candidate in {"", "change-this-agent-key-before-production"}


def _get_agent_api_key() -> str:
    stored_value = str(db.get_setting("agent_api_key", "") or "").strip()
    if stored_value:
        return stored_value
    configured_value = str(CONFIG.get("agent", {}).get("api_key", "") or "").strip()
    if _is_placeholder_agent_key(configured_value):
        return ""
    return configured_value


def _agent_backend_url() -> str:
    return f"http://{CONFIG['app']['host']}:{CONFIG['app']['port']}"


def _agent_settings_payload(include_secret: bool = False) -> Dict[str, Any]:
    api_key = _get_agent_api_key()
    payload = {
        "configured": bool(api_key),
        "key_preview": f"{api_key[:6]}...{api_key[-4:]}" if len(api_key) >= 12 else ("Configured" if api_key else "Not configured"),
        "poll_seconds": int(CONFIG["agent"].get("poll_seconds", 5)),
        "backend_url": _agent_backend_url(),
        "ingest_endpoint": f"{_agent_backend_url()}/api/logs/ingest",
    }
    payload["agent_command"] = (
        "python agent/log_agent.py "
        f"--backend {payload['backend_url']} "
        f"--api-key {api_key if api_key else '<set-agent-key-first>'}"
    )
    if include_secret:
        payload["api_key"] = api_key
    return payload


def _extract_token(authorization: Optional[str], x_auth_token: Optional[str]) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    if x_auth_token:
        return x_auth_token
    return None


def _normalize_username(value: str) -> str:
    username = (value or "").strip()
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")
    return username


def _validate_password(value: str) -> str:
    password = value or ""
    minimum_length = int(CONFIG["auth"].get("minimum_password_length", 8))
    if len(password) < minimum_length:
        raise HTTPException(status_code=400, detail=f"Password must be at least {minimum_length} characters long")
    return password


def _normalize_role(value: str) -> str:
    role = (value or "employee").strip().lower()
    if role not in {"admin", "employee"}:
        raise HTTPException(status_code=400, detail="Role must be admin or employee")
    return role


def _generate_user_id(role: str) -> str:
    prefix = "ADM" if role == "admin" else "USR"
    return f"{prefix}-{secrets.token_hex(3).upper()}"


def get_current_user(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_auth_token: Optional[str] = Header(None, alias="X-Auth-Token"),
) -> Dict[str, Any]:
    token = _extract_token(authorization, x_auth_token)
    if not token or token not in SESSIONS:
        raise HTTPException(status_code=401, detail="Authentication required")
    session = SESSIONS[token]
    if datetime.utcnow() > session["expires_at"]:
        SESSIONS.pop(token, None)
        raise HTTPException(status_code=401, detail="Session expired")
    return session["user"]


def require_admin(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


def authorize_ingest(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_auth_token: Optional[str] = Header(None, alias="X-Auth-Token"),
    x_agent_key: Optional[str] = Header(None, alias="X-Agent-Key"),
) -> Dict[str, Any]:
    configured_agent_key = _get_agent_api_key()
    if x_agent_key:
        if configured_agent_key and secrets.compare_digest(x_agent_key, configured_agent_key):
            return {"mode": "agent", "username": "log-agent", "role": "agent"}
        if not configured_agent_key:
            raise HTTPException(status_code=503, detail="Agent ingestion key has not been configured yet")
        raise HTTPException(status_code=401, detail="Invalid agent ingestion key")
    user = get_current_user(authorization=authorization, x_auth_token=x_auth_token)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only admin users or the agent can ingest logs")
    return user


def _risk_distribution(latest_scores: List[Dict[str, Any]]) -> Dict[str, int]:
    distribution = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for row in latest_scores:
        distribution[row["risk_level"]] = distribution.get(row["risk_level"], 0) + 1
    return distribution


def _recent_activity(limit: int = 20, username: Optional[str] = None) -> List[Dict[str, Any]]:
    return db.get_recent_logs(username=username, limit=limit)


def _ingest_records(records: List[Dict[str, Any]], source_name: str) -> Dict[str, Any]:
    if not records:
        return {"ingested_logs": 0, "features_created": 0, "alerts_created": 0, "users_processed": []}

    impacted_users: List[str] = []
    for record in records:
        raw_id = db.insert_raw_log(source_name, record)
        db.insert_normalized_log(raw_id, record)
        impacted_users.append(record["username"])
    summary = _process_users(sorted(set(impacted_users)))
    summary["ingested_logs"] = len(records)
    return summary


def _process_users(usernames: List[str]) -> Dict[str, Any]:
    all_logs = db.get_logs_df()
    if all_logs.empty:
        return {"features_created": 0, "alerts_created": 0, "users_processed": []}

    feature_rows = feature_service.extract(all_logs, usernames)
    if not feature_rows:
        return {"features_created": 0, "alerts_created": 0, "users_processed": []}

    for feature_row in feature_rows:
        feature_row["feature_id"] = db.save_user_feature(feature_row)

    history_df = db.get_feature_history_df()
    model_meta = model_service.train(history_df, CONFIG) if CONFIG["ml"].get("retrain_on_ingest", True) else model_service.ensure_model(history_df, CONFIG)
    db.set_setting("model_metadata", asdict(model_meta))

    scoring_df = pd.DataFrame(feature_rows)
    anomaly_scores = model_service.score(scoring_df)
    created_alerts = 0
    processed: List[Dict[str, Any]] = []

    for feature_row, anomaly_score in zip(feature_rows, anomaly_scores):
        risk_result = risk_engine.calculate(feature_row, float(anomaly_score))
        ml_score_id = db.save_ml_score(
            {
                "user_id": feature_row.get("user_id"),
                "username": feature_row["username"],
                "feature_id": feature_row["feature_id"],
                "anomaly_score": float(anomaly_score),
                "risk_score": risk_result["risk_score"],
                "risk_level": risk_result["risk_level"],
                "score_label": model_service.label_from_score(float(anomaly_score)),
                "explanation": risk_result["explanation"],
                "model_version": model_meta.model_version,
            }
        )
        alert = alert_engine.evaluate(feature_row, ml_score_id, float(anomaly_score), risk_result)
        if alert and alert.get("created"):
            created_alerts += 1
        processed.append(
            {
                "username": feature_row["username"],
                "anomaly_score": round(float(anomaly_score), 4),
                "risk_score": risk_result["risk_score"],
                "risk_level": risk_result["risk_level"],
            }
        )

    return {
        "features_created": len(feature_rows),
        "alerts_created": created_alerts,
        "users_processed": processed,
        "model": asdict(model_meta),
    }


def _admin_dashboard_payload() -> Dict[str, Any]:
    users = db.list_users()
    latest_scores = db.get_latest_scores()
    alerts = db.list_alerts(limit=25)
    incidents = db.list_incidents(limit=25)
    recent_logs = _recent_activity(limit=25)
    active_alerts = [alert for alert in alerts if alert["status"] != "Resolved"]
    high_risk_users = [row for row in latest_scores if row["risk_score"] > 60]
    user_timeline = recent_logs[:20]
    return {
        "total_users": len(users),
        "total_logs": db.count_table("normalized_logs"),
        "active_alerts": len(active_alerts),
        "high_risk_users": len(high_risk_users),
        "risk_distribution": _risk_distribution(latest_scores),
        "recent_alerts": alerts,
        "timeline": user_timeline,
        "top_risky_users": latest_scores[:10],
        "incidents": incidents,
        "recent_logs": recent_logs,
        "model_metadata": db.get_setting("model_metadata", {}),
        "users": users,
        "agent_settings": _agent_settings_payload(include_secret=True),
    }


def _user_dashboard_payload(username: str) -> Dict[str, Any]:
    latest_snapshot = db.get_latest_risk_snapshot(username) or {
        "risk_score": 0,
        "risk_level": "Low",
        "anomaly_score": 0.0,
        "explanation": "No model score yet. Upload or ingest logs to calculate risk.",
        "features": {},
    }
    return {
        "profile": db.get_user(username),
        "risk": {
            "risk_score": int(latest_snapshot.get("risk_score", 0)),
            "risk_level": latest_snapshot.get("risk_level", "Low"),
            "anomaly_score": round(float(latest_snapshot.get("anomaly_score", 0.0)), 4),
            "explanation": latest_snapshot.get("explanation", ""),
            "features": latest_snapshot.get("features", {}),
        },
        "recent_alerts": db.list_alerts(username=username, limit=20),
        "timeline": db.get_timeline(username, limit=30),
        "recent_logs": db.get_recent_logs(username=username, limit=20),
    }


@app.get("/")
def root() -> RedirectResponse:
    return RedirectResponse(url="/login", status_code=302)


@app.get("/login")
def login_page() -> FileResponse:
    return _page("login.html")


@app.get("/admin")
def admin_page() -> FileResponse:
    return _page("admin_dashboard.html")


@app.get("/user")
def user_page() -> FileResponse:
    return _page("user_dashboard.html")


@app.get("/alerts")
def alerts_page() -> FileResponse:
    return _page("alerts.html")


@app.get("/incidents")
def incidents_page() -> FileResponse:
    return _page("incidents.html")


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "healthy",
        "app": CONFIG["app"]["title"],
        "database": str(DATABASE_PATH),
        "model_path": str(MODEL_PATH),
        "agent_key_configured": bool(_get_agent_api_key()),
        **_bootstrap_status(),
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.get("/api/auth/bootstrap/status")
def bootstrap_status() -> Dict[str, Any]:
    return _bootstrap_status()


@app.post("/api/auth/bootstrap")
def bootstrap_admin(payload: BootstrapAdminRequest) -> Dict[str, Any]:
    status = _bootstrap_status()
    if not status["bootstrap_required"]:
        raise HTTPException(status_code=409, detail="An administrator account already exists")

    username = _normalize_username(payload.username)
    password = _validate_password(payload.password)
    department = (payload.department or CONFIG["auth"].get("bootstrap_admin_department") or "Security Operations").strip()

    try:
        user = db.create_user(
            user_id=_generate_user_id("admin"),
            username=username,
            password=password,
            role="admin",
            department=department,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {
        "user": user,
        "expires_at": datetime.utcnow() + _session_timeout(),
    }
    return {
        "status": "success",
        "token": token,
        "user": user,
        "redirect": "/admin",
    }


@app.post("/api/auth/login")
def login(payload: LoginRequest) -> Dict[str, Any]:
    if _bootstrap_status()["bootstrap_required"]:
        raise HTTPException(status_code=409, detail="Create the initial administrator account first")
    user = db.verify_user(payload.username, payload.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = secrets.token_urlsafe(32)
    SESSIONS[token] = {
        "user": user,
        "expires_at": datetime.utcnow() + _session_timeout(),
    }
    return {
        "token": token,
        "user": user,
        "redirect": "/admin" if user["role"] == "admin" else "/user",
    }


@app.get("/api/auth/me")
def auth_me(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    return {"user": user}


@app.post("/api/auth/logout")
def logout(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_auth_token: Optional[str] = Header(None, alias="X-Auth-Token"),
) -> Dict[str, Any]:
    token = _extract_token(authorization, x_auth_token)
    if token:
        SESSIONS.pop(token, None)
    return {"status": "ok"}


@app.post("/api/logs/upload")
async def upload_logs(file: UploadFile = File(...), _admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    content = await file.read()
    records = parser_service.parse_upload(file.filename or "upload.csv", content)
    summary = _ingest_records(records, f"upload:{file.filename}")
    return {"status": "success", "records": len(records), **summary}


@app.post("/api/logs/ingest")
async def ingest_logs(request: Request, _actor: Dict[str, Any] = Depends(authorize_ingest)) -> Dict[str, Any]:
    payload = await request.json()
    records = parser_service.parse_api_payload(payload)
    summary = _ingest_records(records, "api_ingest")
    return {"status": "success", "records": len(records), **summary}


@app.post("/api/model/train")
def train_model(_admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    history_df = db.get_feature_history_df()
    metadata = model_service.train(history_df, CONFIG)
    db.set_setting("model_metadata", asdict(metadata))
    return {"status": "success", "model": asdict(metadata)}


@app.get("/api/admin/dashboard")
def admin_dashboard(_admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    return _admin_dashboard_payload()


@app.get("/api/settings/agent")
def get_agent_settings(_admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    return {"status": "success", "agent_settings": _agent_settings_payload(include_secret=True)}


@app.put("/api/settings/agent")
def update_agent_settings(payload: AgentSettingsUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    api_key = (payload.api_key or "").strip()
    if len(api_key) < 16:
        raise HTTPException(status_code=400, detail="Agent API key must be at least 16 characters long")
    db.set_setting("agent_api_key", api_key)
    return {"status": "success", "agent_settings": _agent_settings_payload(include_secret=True)}


@app.post("/api/settings/agent/rotate")
def rotate_agent_settings(_admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    api_key = "itds_" + secrets.token_urlsafe(24)
    db.set_setting("agent_api_key", api_key)
    return {"status": "success", "agent_settings": _agent_settings_payload(include_secret=True)}


@app.get("/api/user/dashboard")
def user_dashboard(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    return _user_dashboard_payload(user["username"])


@app.get("/api/alerts")
def alerts(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user["role"] == "admin":
        return {"alerts": db.list_alerts(limit=100)}
    return {"alerts": db.list_alerts(username=user["username"], limit=100)}


@app.patch("/api/alerts/{alert_id}")
def update_alert(alert_id: int, payload: AlertStatusRequest, _admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    changed = db.update_alert_status(alert_id, payload.status)
    if not changed:
        raise HTTPException(status_code=404, detail="Alert not found")
    return {"status": "success"}


@app.post("/api/incidents/from-alert/{alert_id}")
def create_incident(alert_id: int, payload: IncidentCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    alert = db.get_alert(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    incident = incident_manager.create_from_alert(alert, note=payload.note or "")
    return {"status": "success", "incident": incident}


@app.get("/api/incidents")
def incidents(user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user["role"] == "admin":
        return {"incidents": db.list_incidents(limit=100)}
    return {"incidents": db.list_incidents(username=user["username"], limit=100)}


@app.patch("/api/incidents/{incident_id}")
def update_incident(incident_id: int, payload: IncidentUpdateRequest, _admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    incident = incident_manager.update(
        incident_id,
        status=payload.status,
        note=payload.note,
        resolution_notes=payload.resolution_notes,
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"status": "success", "incident": incident}


@app.get("/api/users")
def users(_admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    return {"users": db.list_users(), "scores": db.get_latest_scores()}


@app.post("/api/users")
def create_user(payload: UserCreateRequest, _admin: Dict[str, Any] = Depends(require_admin)) -> Dict[str, Any]:
    username = _normalize_username(payload.username)
    password = _validate_password(payload.password)
    role = _normalize_role(payload.role)
    department = (payload.department or "").strip() or None
    try:
        user = db.create_user(
            user_id=_generate_user_id(role),
            username=username,
            password=password,
            role=role,
            department=department,
        )
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"status": "success", "user": user}


@app.get("/api/timeline/{username}")
def timeline(username: str, user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    if user["role"] != "admin" and user["username"] != username:
        raise HTTPException(status_code=403, detail="You can only view your own timeline")
    return {"timeline": db.get_timeline(username, limit=50)}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app:app",
        host=CONFIG["app"]["host"],
        port=int(CONFIG["app"]["port"]),
        reload=False,
    )
