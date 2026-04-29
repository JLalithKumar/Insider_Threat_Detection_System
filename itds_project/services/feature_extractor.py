"""
User behavior feature extraction.

Features are aggregated per user over a rolling window and later sent to the
Isolation Forest model for anomaly detection.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List

import pandas as pd


class FeatureExtractorService:
    """Converts normalized logs into behavior features per user."""

    def __init__(self, config: Dict[str, Any], window_hours: int = 24):
        self.config = config
        self.window_hours = window_hours
        self.start_hour = int(config["working_hours"]["start_hour"])
        self.end_hour = int(config["working_hours"]["end_hour"])
        self.sensitive_keywords = [keyword.lower() for keyword in config["rules"]["sensitive_file_keywords"]]

    def extract(self, dataframe: pd.DataFrame, target_users: List[str]) -> List[Dict[str, Any]]:
        if dataframe.empty:
            return []

        frame = dataframe.copy()
        frame["timestamp"] = pd.to_datetime(frame["timestamp"], errors="coerce")
        frame = frame.dropna(subset=["timestamp", "username"])
        frame["download_size"] = pd.to_numeric(frame.get("download_size"), errors="coerce").fillna(0.0)
        frame["hour"] = frame["timestamp"].dt.hour

        window_end = frame["timestamp"].max()
        window_start = window_end - timedelta(hours=self.window_hours)
        recent = frame[frame["timestamp"] >= window_start]

        features: List[Dict[str, Any]] = []
        for username in target_users:
            user_recent = recent[recent["username"] == username].copy()
            if user_recent.empty:
                continue
            user_all = frame[frame["username"] == username].copy()
            features.append(self._build_feature_row(user_recent, user_all, window_start, window_end))
        return features

    def _build_feature_row(
        self,
        user_recent: pd.DataFrame,
        user_all: pd.DataFrame,
        window_start: datetime,
        window_end: datetime,
    ) -> Dict[str, Any]:
        username = str(user_recent.iloc[0]["username"])
        user_id = user_recent.iloc[0].get("user_id")
        login_events = user_recent[user_recent["event_type"] == "authentication"]
        failed_events = user_recent[user_recent["status"].str.contains("fail", case=False, na=False)]
        denied_events = user_recent[user_recent["status"].str.contains("denied", case=False, na=False)]
        unusual_login_time = login_events[
            (login_events["hour"] < self.start_hour) | (login_events["hour"] >= self.end_hour)
        ]
        file_events = user_recent[user_recent["file_accessed"].fillna("") != ""]
        sensitive_events = file_events[file_events["file_accessed"].fillna("").str.lower().apply(self._is_sensitive)]

        user_recent = user_recent.sort_values("timestamp")
        location_change = max(int(user_recent["location"].fillna("Unknown").nunique()) - 1, 0)

        feature_row = {
            "user_id": user_id,
            "username": username,
            "window_start": window_start.isoformat(),
            "window_end": window_end.isoformat(),
            "login_frequency": round(len(login_events) / max(self.window_hours, 1), 3),
            "failed_login_count": int(len(failed_events)),
            "denied_access_count": int(len(denied_events)),
            "ip_diversity": int(user_recent["source_ip"].fillna("").replace("", pd.NA).dropna().nunique()),
            "device_diversity": int(user_recent["device_id"].fillna("").replace("", pd.NA).dropna().nunique()),
            "unusual_login_time": int(len(unusual_login_time)),
            "file_access_count": int(len(file_events)),
            "download_volume": float(user_recent["download_size"].sum()),
            "location_change": int(location_change),
            "sensitive_file_access_count": int(len(sensitive_events)),
            "total_events": int(len(user_recent)),
            "baseline_ips": sorted(user_all["source_ip"].fillna("").replace("", pd.NA).dropna().unique().tolist()),
            "baseline_devices": sorted(user_all["device_id"].fillna("").replace("", pd.NA).dropna().unique().tolist()),
            "baseline_hours": sorted(user_all["timestamp"].dt.hour.unique().tolist()),
        }
        return feature_row

    def _is_sensitive(self, file_name: str) -> bool:
        file_name = str(file_name or "").lower()
        return any(keyword in file_name for keyword in self.sensitive_keywords)
