"""
SQLite persistence for the demo-ready Insider Threat Detection System.

The database layer is intentionally explicit so students can follow how raw
logs, normalized logs, features, ML scores, alerts, and incidents connect.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional

import pandas as pd


class DatabaseManager:
    """Small SQLite wrapper used by the ITDS services and API layer."""

    def __init__(self, db_path: str):
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection

    def _init_schema(self) -> None:
        connection = self._connect()
        cursor = connection.cursor()

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT UNIQUE NOT NULL,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                department TEXT,
                created_at TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS raw_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source TEXT NOT NULL,
                payload TEXT NOT NULL,
                received_at TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS normalized_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                raw_log_id INTEGER,
                user_id TEXT,
                username TEXT NOT NULL,
                role TEXT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source_ip TEXT,
                device_id TEXT,
                location TEXT,
                status TEXT,
                file_accessed TEXT,
                download_size REAL DEFAULT 0,
                action TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(raw_log_id) REFERENCES raw_logs(id)
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS user_features (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                username TEXT NOT NULL,
                window_start TEXT NOT NULL,
                window_end TEXT NOT NULL,
                login_frequency REAL DEFAULT 0,
                failed_login_count INTEGER DEFAULT 0,
                denied_access_count INTEGER DEFAULT 0,
                ip_diversity INTEGER DEFAULT 0,
                device_diversity INTEGER DEFAULT 0,
                unusual_login_time INTEGER DEFAULT 0,
                file_access_count INTEGER DEFAULT 0,
                download_volume REAL DEFAULT 0,
                location_change INTEGER DEFAULT 0,
                sensitive_file_access_count INTEGER DEFAULT 0,
                total_events INTEGER DEFAULT 0,
                features_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS ml_scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT,
                username TEXT NOT NULL,
                feature_id INTEGER NOT NULL,
                anomaly_score REAL NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                score_label TEXT NOT NULL,
                explanation TEXT NOT NULL,
                model_version TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(feature_id) REFERENCES user_features(id)
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_uid TEXT UNIQUE NOT NULL,
                user_id TEXT,
                username TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                reason TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                status TEXT NOT NULL,
                feature_id INTEGER,
                ml_score_id INTEGER,
                signature TEXT,
                details_json TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(feature_id) REFERENCES user_features(id),
                FOREIGN KEY(ml_score_id) REFERENCES ml_scores(id)
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                user_id TEXT,
                username TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                resolution_notes TEXT,
                actions_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(alert_id) REFERENCES alerts(id)
            )
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                setting_key TEXT UNIQUE NOT NULL,
                setting_value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )

        connection.commit()
        connection.close()

    @staticmethod
    def hash_password(password: str) -> str:
        return hashlib.sha256(password.encode("utf-8")).hexdigest()

    def seed_default_users(self, users: Iterable[Dict[str, Any]]) -> None:
        connection = self._connect()
        cursor = connection.cursor()
        now = datetime.utcnow().isoformat()
        for user in users:
            cursor.execute(
                """
                INSERT OR IGNORE INTO users (user_id, username, password_hash, role, department, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    user["user_id"],
                    user["username"],
                    self.hash_password(user["password"]),
                    user["role"],
                    user.get("department"),
                    now,
                ),
            )
        connection.commit()
        connection.close()

    def has_any_users(self) -> bool:
        connection = self._connect()
        count = connection.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"]
        connection.close()
        return bool(count)

    def count_users_by_role(self, role: str) -> int:
        connection = self._connect()
        count = connection.execute("SELECT COUNT(*) AS count FROM users WHERE role = ?", (role,)).fetchone()["count"]
        connection.close()
        return int(count)

    def has_admin_user(self) -> bool:
        return self.count_users_by_role("admin") > 0

    def create_user(
        self,
        user_id: str,
        username: str,
        password: str,
        role: str,
        department: Optional[str] = None,
    ) -> Dict[str, Any]:
        connection = self._connect()
        cursor = connection.cursor()
        now = datetime.utcnow().isoformat()
        try:
            cursor.execute(
                """
                INSERT INTO users (user_id, username, password_hash, role, department, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    username,
                    self.hash_password(password),
                    role,
                    department,
                    now,
                ),
            )
            connection.commit()
        except sqlite3.IntegrityError as exc:
            connection.close()
            raise ValueError("A user with that username or user ID already exists.") from exc
        user_row = connection.execute(
            "SELECT id, user_id, username, role, department, created_at FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        connection.close()
        return dict(user_row)

    def verify_user(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        connection.close()
        if not row:
            return None
        payload = dict(row)
        if payload["password_hash"] != self.hash_password(password):
            return None
        payload.pop("password_hash", None)
        return payload

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute("SELECT id, user_id, username, role, department, created_at FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        connection.close()
        return dict(row) if row else None

    def list_users(self) -> List[Dict[str, Any]]:
        connection = self._connect()
        rows = connection.execute(
            "SELECT id, user_id, username, role, department, created_at FROM users ORDER BY role, username"
        ).fetchall()
        connection.close()
        return [dict(row) for row in rows]

    def insert_raw_log(self, source: str, payload: Dict[str, Any]) -> int:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO raw_logs (source, payload, received_at) VALUES (?, ?, ?)",
            (source, json.dumps(payload, default=str), datetime.utcnow().isoformat()),
        )
        log_id = int(cursor.lastrowid)
        connection.commit()
        connection.close()
        return log_id

    def insert_normalized_log(self, raw_log_id: Optional[int], record: Dict[str, Any]) -> int:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            """
            INSERT INTO normalized_logs (
                raw_log_id, user_id, username, role, timestamp, event_type, source_ip,
                device_id, location, status, file_accessed, download_size, action, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                raw_log_id,
                record.get("user_id"),
                record["username"],
                record.get("role"),
                record["timestamp"],
                record["event_type"],
                record.get("source_ip"),
                record.get("device_id"),
                record.get("location"),
                record.get("status"),
                record.get("file_accessed"),
                float(record.get("download_size", 0) or 0),
                record.get("action"),
                datetime.utcnow().isoformat(),
            ),
        )
        inserted_id = int(cursor.lastrowid)
        connection.commit()
        connection.close()
        return inserted_id

    def get_logs_df(self, username: Optional[str] = None, limit: Optional[int] = None) -> pd.DataFrame:
        query = "SELECT * FROM normalized_logs"
        params: List[Any] = []
        if username:
            query += " WHERE username = ?"
            params.append(username)
        query += " ORDER BY datetime(timestamp) ASC, id ASC"
        if limit:
            query += " LIMIT ?"
            params.append(limit)
        connection = self._connect()
        dataframe = pd.read_sql_query(query, connection, params=params)
        connection.close()
        return dataframe

    def get_recent_logs(self, username: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        query = "SELECT * FROM normalized_logs"
        params: List[Any] = []
        if username:
            query += " WHERE username = ?"
            params.append(username)
        query += " ORDER BY datetime(timestamp) DESC, id DESC LIMIT ?"
        params.append(limit)
        connection = self._connect()
        rows = connection.execute(query, params).fetchall()
        connection.close()
        return [dict(row) for row in rows]

    def save_user_feature(self, feature_row: Dict[str, Any]) -> int:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            """
            INSERT INTO user_features (
                user_id, username, window_start, window_end, login_frequency, failed_login_count,
                denied_access_count, ip_diversity, device_diversity, unusual_login_time,
                file_access_count, download_volume, location_change, sensitive_file_access_count,
                total_events, features_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                feature_row.get("user_id"),
                feature_row["username"],
                feature_row["window_start"],
                feature_row["window_end"],
                float(feature_row.get("login_frequency", 0)),
                int(feature_row.get("failed_login_count", 0)),
                int(feature_row.get("denied_access_count", 0)),
                int(feature_row.get("ip_diversity", 0)),
                int(feature_row.get("device_diversity", 0)),
                int(feature_row.get("unusual_login_time", 0)),
                int(feature_row.get("file_access_count", 0)),
                float(feature_row.get("download_volume", 0)),
                int(feature_row.get("location_change", 0)),
                int(feature_row.get("sensitive_file_access_count", 0)),
                int(feature_row.get("total_events", 0)),
                json.dumps(feature_row, default=str),
                datetime.utcnow().isoformat(),
            ),
        )
        feature_id = int(cursor.lastrowid)
        connection.commit()
        connection.close()
        return feature_id

    def get_feature_history_df(self, username: Optional[str] = None) -> pd.DataFrame:
        query = "SELECT * FROM user_features"
        params: List[Any] = []
        if username:
            query += " WHERE username = ?"
            params.append(username)
        query += " ORDER BY datetime(window_end) ASC, id ASC"
        connection = self._connect()
        dataframe = pd.read_sql_query(query, connection, params=params)
        connection.close()
        return dataframe

    def save_ml_score(self, row: Dict[str, Any]) -> int:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            """
            INSERT INTO ml_scores (
                user_id, username, feature_id, anomaly_score, risk_score, risk_level,
                score_label, explanation, model_version, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row.get("user_id"),
                row["username"],
                row["feature_id"],
                float(row["anomaly_score"]),
                int(row["risk_score"]),
                row["risk_level"],
                row["score_label"],
                row["explanation"],
                row["model_version"],
                datetime.utcnow().isoformat(),
            ),
        )
        score_id = int(cursor.lastrowid)
        connection.commit()
        connection.close()
        return score_id

    def get_latest_risk_snapshot(self, username: str) -> Optional[Dict[str, Any]]:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT ml_scores.*, user_features.features_json, user_features.window_end
            FROM ml_scores
            JOIN user_features ON user_features.id = ml_scores.feature_id
            WHERE ml_scores.username = ?
            ORDER BY datetime(ml_scores.created_at) DESC, ml_scores.id DESC
            LIMIT 1
            """,
            (username,),
        )
        row = cursor.fetchone()
        connection.close()
        if not row:
            return None
        payload = dict(row)
        payload["features"] = json.loads(payload.pop("features_json", "{}") or "{}")
        return payload

    def find_open_alert_by_signature(self, username: str, signature: str) -> Optional[Dict[str, Any]]:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            """
            SELECT * FROM alerts
            WHERE username = ? AND signature = ? AND status IN ('Open', 'In Progress')
            ORDER BY datetime(created_at) DESC LIMIT 1
            """,
            (username, signature),
        )
        row = cursor.fetchone()
        connection.close()
        return dict(row) if row else None

    def create_alert(self, alert: Dict[str, Any]) -> int:
        connection = self._connect()
        cursor = connection.cursor()
        now = datetime.utcnow().isoformat()
        cursor.execute(
            """
            INSERT INTO alerts (
                alert_uid, user_id, username, risk_score, risk_level, reason, timestamp, status,
                feature_id, ml_score_id, signature, details_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert["alert_uid"],
                alert.get("user_id"),
                alert["username"],
                int(alert["risk_score"]),
                alert["risk_level"],
                alert["reason"],
                alert["timestamp"],
                alert.get("status", "Open"),
                alert.get("feature_id"),
                alert.get("ml_score_id"),
                alert.get("signature"),
                json.dumps(alert.get("details", {}), default=str),
                now,
                now,
            ),
        )
        alert_id = int(cursor.lastrowid)
        connection.commit()
        connection.close()
        return alert_id

    def list_alerts(self, username: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        query = "SELECT * FROM alerts"
        params: List[Any] = []
        if username:
            query += " WHERE username = ?"
            params.append(username)
        query += " ORDER BY datetime(timestamp) DESC, id DESC LIMIT ?"
        params.append(limit)
        connection = self._connect()
        rows = connection.execute(query, params).fetchall()
        connection.close()
        output: List[Dict[str, Any]] = []
        for row in rows:
            payload = dict(row)
            payload["details"] = json.loads(payload.get("details_json") or "{}")
            output.append(payload)
        return output

    def get_alert(self, alert_id: int) -> Optional[Dict[str, Any]]:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,))
        row = cursor.fetchone()
        connection.close()
        if not row:
            return None
        payload = dict(row)
        payload["details"] = json.loads(payload.get("details_json") or "{}")
        return payload

    def update_alert_status(self, alert_id: int, status: str) -> bool:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
            (status, datetime.utcnow().isoformat(), alert_id),
        )
        changed = cursor.rowcount > 0
        connection.commit()
        connection.close()
        return changed

    def create_incident(self, alert_id: int, username: str, user_id: Optional[str], title: str, severity: str, notes: str) -> int:
        connection = self._connect()
        cursor = connection.cursor()
        now = datetime.utcnow().isoformat()
        cursor.execute(
            """
            INSERT INTO incidents (
                alert_id, user_id, username, title, severity, status, notes,
                resolution_notes, actions_json, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                user_id,
                username,
                title,
                severity,
                "Open",
                notes,
                "",
                json.dumps([{"timestamp": now, "action": "Incident created", "note": notes}], default=str),
                now,
                now,
            ),
        )
        incident_id = int(cursor.lastrowid)
        connection.commit()
        connection.close()
        return incident_id

    def list_incidents(self, username: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        query = "SELECT * FROM incidents"
        params: List[Any] = []
        if username:
            query += " WHERE username = ?"
            params.append(username)
        query += " ORDER BY datetime(updated_at) DESC, id DESC LIMIT ?"
        params.append(limit)
        connection = self._connect()
        rows = connection.execute(query, params).fetchall()
        connection.close()
        incidents: List[Dict[str, Any]] = []
        for row in rows:
            payload = dict(row)
            payload["actions"] = json.loads(payload.get("actions_json") or "[]")
            incidents.append(payload)
        return incidents

    def get_incident(self, incident_id: int) -> Optional[Dict[str, Any]]:
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
        row = cursor.fetchone()
        connection.close()
        if not row:
            return None
        payload = dict(row)
        payload["actions"] = json.loads(payload.get("actions_json") or "[]")
        return payload

    def update_incident(self, incident_id: int, status: Optional[str] = None, note: Optional[str] = None, resolution_notes: Optional[str] = None) -> bool:
        incident = self.get_incident(incident_id)
        if not incident:
            return False
        actions = incident["actions"]
        if note:
            actions.append(
                {
                    "timestamp": datetime.utcnow().isoformat(),
                    "action": "Analyst note",
                    "note": note,
                }
            )
        updates = {
            "status": status or incident["status"],
            "notes": note or incident.get("notes", ""),
            "resolution_notes": resolution_notes if resolution_notes is not None else incident.get("resolution_notes", ""),
            "actions_json": json.dumps(actions, default=str),
            "updated_at": datetime.utcnow().isoformat(),
        }
        connection = self._connect()
        cursor = connection.cursor()
        cursor.execute(
            """
            UPDATE incidents
            SET status = ?, notes = ?, resolution_notes = ?, actions_json = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                updates["status"],
                updates["notes"],
                updates["resolution_notes"],
                updates["actions_json"],
                updates["updated_at"],
                incident_id,
            ),
        )
        changed = cursor.rowcount > 0
        connection.commit()
        connection.close()
        return changed

    def count_table(self, table_name: str) -> int:
        connection = self._connect()
        value = connection.execute(f"SELECT COUNT(*) AS count FROM {table_name}").fetchone()["count"]
        connection.close()
        return int(value)

    def get_top_risky_users(self, limit: int = 5) -> List[Dict[str, Any]]:
        query = """
            SELECT latest.username, latest.risk_score, latest.risk_level, latest.explanation, latest.created_at
            FROM ml_scores AS latest
            INNER JOIN (
                SELECT username, MAX(id) AS max_id
                FROM ml_scores
                GROUP BY username
            ) grouped ON grouped.max_id = latest.id
            ORDER BY latest.risk_score DESC, latest.id DESC
            LIMIT ?
        """
        connection = self._connect()
        rows = connection.execute(query, (limit,)).fetchall()
        connection.close()
        return [dict(row) for row in rows]

    def get_latest_scores(self) -> List[Dict[str, Any]]:
        query = """
            SELECT latest.*
            FROM ml_scores AS latest
            INNER JOIN (
                SELECT username, MAX(id) AS max_id
                FROM ml_scores
                GROUP BY username
            ) grouped ON grouped.max_id = latest.id
            ORDER BY latest.risk_score DESC, latest.id DESC
        """
        connection = self._connect()
        rows = connection.execute(query).fetchall()
        connection.close()
        return [dict(row) for row in rows]

    def get_timeline(self, username: str, limit: int = 30) -> List[Dict[str, Any]]:
        query = """
            SELECT timestamp, event_type, action, status, source_ip, device_id, location, file_accessed, download_size
            FROM normalized_logs
            WHERE username = ?
            ORDER BY datetime(timestamp) DESC, id DESC
            LIMIT ?
        """
        connection = self._connect()
        rows = connection.execute(query, (username, limit)).fetchall()
        connection.close()
        return [dict(row) for row in rows]

    def set_setting(self, key: str, value: Any) -> None:
        connection = self._connect()
        connection.execute(
            """
            INSERT INTO settings (setting_key, setting_value, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET
                setting_value = excluded.setting_value,
                updated_at = excluded.updated_at
            """,
            (key, json.dumps(value, default=str), datetime.utcnow().isoformat()),
        )
        connection.commit()
        connection.close()

    def get_setting(self, key: str, default: Any = None) -> Any:
        connection = self._connect()
        row = connection.execute("SELECT setting_value FROM settings WHERE setting_key = ?", (key,)).fetchone()
        connection.close()
        if not row:
            return default
        try:
            return json.loads(row["setting_value"])
        except Exception:
            return row["setting_value"]
