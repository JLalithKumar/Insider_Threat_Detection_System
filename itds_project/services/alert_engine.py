"""
Explainable alert generation for ITDS.
"""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from typing import Any, Dict, Optional

from database import DatabaseManager


class AlertEngine:
    """Creates explainable alerts from risk results and avoids simple duplicates."""

    def __init__(self, db: DatabaseManager, config: Dict[str, Any]):
        self.db = db
        self.config = config
        self.min_alert_score = int(config["risk"]["min_alert_score"])

    def evaluate(self, feature_row: Dict[str, Any], ml_score_id: int, anomaly_score: float, risk_result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if int(risk_result["risk_score"]) < self.min_alert_score:
            return None

        signature = self._signature(feature_row, risk_result)
        existing = self.db.find_open_alert_by_signature(feature_row["username"], signature)
        if existing:
            existing["created"] = False
            return existing

        alert = {
            "alert_uid": str(uuid.uuid4()),
            "user_id": feature_row.get("user_id"),
            "username": feature_row["username"],
            "risk_score": int(risk_result["risk_score"]),
            "risk_level": risk_result["risk_level"],
            "reason": risk_result["explanation"],
            "timestamp": datetime.utcnow().isoformat(),
            "status": "Open",
            "feature_id": feature_row["feature_id"],
            "ml_score_id": ml_score_id,
            "signature": signature,
            "details": {
                "anomaly_score": anomaly_score,
                "reasons": risk_result["reasons"],
                "feature_snapshot": feature_row,
            },
        }
        alert["id"] = self.db.create_alert(alert)
        alert["created"] = True
        return alert

    def _signature(self, feature_row: Dict[str, Any], risk_result: Dict[str, Any]) -> str:
        basis = "|".join(
            [
                feature_row["username"],
                risk_result["risk_level"],
                str(feature_row.get("failed_login_count", 0)),
                str(feature_row.get("denied_access_count", 0)),
                str(feature_row.get("unusual_login_time", 0)),
                str(feature_row.get("sensitive_file_access_count", 0)),
                str(int(float(feature_row.get("download_volume", 0)) // (1024 * 1024))),
            ]
        )
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()
