"""
Risk scoring logic.

Combines ML anomaly output with explainable rule-based behavior signals so the
system can generate a final practical risk score for analysts.
"""
from __future__ import annotations

from typing import Any, Dict, List


class RiskEngine:
    """Calculates a final 0-100 risk score and supporting reasons."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.large_download_mb = float(config["risk"]["large_download_mb"])

    def calculate(self, feature_row: Dict[str, Any], anomaly_score: float) -> Dict[str, Any]:
        score = 0.0
        reasons: List[str] = []

        score += anomaly_score * 55
        if anomaly_score >= 0.65:
            reasons.append("the Isolation Forest model marked the user behavior as highly anomalous")
        elif anomaly_score >= 0.35:
            reasons.append("the Isolation Forest model marked the user behavior as suspicious")

        failed_login_count = int(feature_row.get("failed_login_count", 0))
        if failed_login_count:
            score += min(failed_login_count * 5, 15)
            reasons.append(f"{failed_login_count} failed login attempt(s)")

        denied_access_count = int(feature_row.get("denied_access_count", 0))
        if denied_access_count:
            score += min(denied_access_count * 4, 12)
            reasons.append(f"{denied_access_count} denied access event(s)")

        unusual_login_time = int(feature_row.get("unusual_login_time", 0))
        if unusual_login_time:
            score += min(unusual_login_time * 4, 12)
            reasons.append("activity outside normal working hours")

        ip_diversity = int(feature_row.get("ip_diversity", 0))
        if ip_diversity > 1:
            score += min((ip_diversity - 1) * 4, 10)
            reasons.append("multiple source IP addresses")

        device_diversity = int(feature_row.get("device_diversity", 0))
        if device_diversity > 1:
            score += min((device_diversity - 1) * 3, 8)
            reasons.append("multiple devices in the same monitoring window")

        location_change = int(feature_row.get("location_change", 0))
        if location_change:
            score += min(location_change * 5, 10)
            reasons.append("location changes during recent activity")

        sensitive_file_access_count = int(feature_row.get("sensitive_file_access_count", 0))
        if sensitive_file_access_count:
            score += min(sensitive_file_access_count * 6, 14)
            reasons.append(f"{sensitive_file_access_count} sensitive file access event(s)")

        download_volume_mb = float(feature_row.get("download_volume", 0)) / (1024 * 1024)
        if download_volume_mb >= self.large_download_mb:
            score += 12
            reasons.append(f"large download volume ({download_volume_mb:.1f} MB)")
        elif download_volume_mb >= (self.large_download_mb * 0.4):
            score += 6
            reasons.append(f"moderately high download volume ({download_volume_mb:.1f} MB)")

        score = max(0, min(int(round(score)), 100))
        risk_level = self._risk_level(score)
        explanation = self._build_explanation(feature_row["username"], reasons)
        return {
            "risk_score": score,
            "risk_level": risk_level,
            "reasons": reasons,
            "explanation": explanation,
        }

    def _risk_level(self, score: int) -> str:
        if score <= int(self.config["risk"]["low_max"]):
            return "Low"
        if score <= int(self.config["risk"]["medium_max"]):
            return "Medium"
        if score <= int(self.config["risk"]["high_max"]):
            return "High"
        return "Critical"

    def _build_explanation(self, username: str, reasons: List[str]) -> str:
        if not reasons:
            return "User activity currently appears normal."
        if len(reasons) == 1:
            return f"User {username} triggered an alert because {reasons[0]}."
        lead = ", ".join(reasons[:-1])
        return f"User {username} triggered an alert because {lead}, and {reasons[-1]}."
