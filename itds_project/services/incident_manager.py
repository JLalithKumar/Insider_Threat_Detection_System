"""
Incident management helpers for the admin workflow.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from database import DatabaseManager


class IncidentManager:
    """Converts alerts into incidents and updates the investigation state."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def create_from_alert(self, alert: Dict[str, Any], note: str = "") -> Dict[str, Any]:
        existing = [item for item in self.db.list_incidents(username=alert["username"], limit=100) if item["alert_id"] == alert["id"]]
        if existing:
            return existing[0]
        incident_id = self.db.create_incident(
            alert_id=alert["id"],
            username=alert["username"],
            user_id=alert.get("user_id"),
            title=f"{alert['risk_level']} risk incident for {alert['username']}",
            severity=alert["risk_level"],
            notes=note or alert["reason"],
        )
        self.db.update_alert_status(alert["id"], "In Progress")
        return self.db.get_incident(incident_id)

    def update(self, incident_id: int, status: Optional[str] = None, note: Optional[str] = None, resolution_notes: Optional[str] = None) -> Optional[Dict[str, Any]]:
        updated = self.db.update_incident(incident_id, status=status, note=note, resolution_notes=resolution_notes)
        if not updated:
            return None
        incident = self.db.get_incident(incident_id)
        if incident and status == "Resolved":
            self.db.update_alert_status(incident["alert_id"], "Resolved")
        elif incident and status == "In Progress":
            self.db.update_alert_status(incident["alert_id"], "In Progress")
        return incident
