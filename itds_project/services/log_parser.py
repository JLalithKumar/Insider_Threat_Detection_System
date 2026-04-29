"""
Log parsing and normalization.

This module validates uploaded and API-provided logs with Pydantic and converts
different inputs into a single schema used across the detection pipeline.
"""
from __future__ import annotations

import io
import json
from datetime import datetime
from typing import Any, Dict, List, Optional

import pandas as pd
from pydantic import BaseModel, Field, field_validator


class UnifiedLogRecord(BaseModel):
    user_id: Optional[str] = Field(default=None)
    username: str
    role: Optional[str] = Field(default="employee")
    timestamp: datetime
    event_type: str = Field(default="authentication")
    source_ip: Optional[str] = Field(default="")
    device_id: Optional[str] = Field(default="")
    location: Optional[str] = Field(default="")
    status: Optional[str] = Field(default="success")
    file_accessed: Optional[str] = Field(default="")
    download_size: Optional[float] = Field(default=0)
    action: Optional[str] = Field(default="login")

    @staticmethod
    def _is_missing(value: Any) -> bool:
        try:
            return value is None or bool(pd.isna(value))
        except Exception:
            return value is None

    @field_validator("username", mode="before")
    @classmethod
    def validate_username(cls, value: Any) -> str:
        value = "" if cls._is_missing(value) else str(value).strip()
        if not value:
            raise ValueError("username is required")
        return value

    @field_validator("role", "event_type", "status", "action", mode="before")
    @classmethod
    def normalize_strings(cls, value: Any) -> str:
        if cls._is_missing(value):
            return ""
        return str(value).strip().lower()

    @field_validator("user_id", "source_ip", "device_id", "location", "file_accessed", mode="before")
    @classmethod
    def normalize_optional_text(cls, value: Any) -> str:
        if cls._is_missing(value):
            return ""
        return str(value).strip()

    @field_validator("download_size", mode="before")
    @classmethod
    def normalize_download_size(cls, value: Any) -> float:
        if cls._is_missing(value) or value in ("", "nan"):
            return 0.0
        return float(value)

    def to_event_dict(self) -> Dict[str, Any]:
        return {
            "user_id": self.user_id or f"generated-{self.username}",
            "username": self.username,
            "role": self.role or "employee",
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type or self._infer_event_type(),
            "source_ip": self.source_ip or "",
            "device_id": self.device_id or "",
            "location": self.location or "",
            "status": self.status or "success",
            "file_accessed": self.file_accessed or "",
            "download_size": float(self.download_size or 0),
            "action": self.action or self._infer_action(),
        }

    def _infer_event_type(self) -> str:
        action = (self.action or "").lower()
        if action in {"login", "logout", "failed_login"}:
            return "authentication"
        return "application_access"

    def _infer_action(self) -> str:
        if (self.status or "").lower() == "denied":
            return "denied"
        if self.download_size and self.download_size > 0:
            return "download"
        if self.file_accessed:
            return "access"
        return "login"


class LogParserService:
    """Parses CSV/JSON uploads and direct API ingests into unified records."""

    def __init__(self, config: Dict[str, Any]):
        self.config = config

    def parse_upload(self, filename: str, content: bytes) -> List[Dict[str, Any]]:
        extension = filename.lower().rsplit(".", 1)[-1]
        if extension == "csv":
            dataframe = pd.read_csv(io.BytesIO(content))
            return self._normalize_dataframe(dataframe)
        if extension == "json":
            payload = json.loads(content.decode("utf-8"))
            return self._normalize_json_payload(payload)
        raise ValueError("Unsupported file type. Please upload CSV or JSON logs.")

    def parse_api_payload(self, payload: Any) -> List[Dict[str, Any]]:
        return self._normalize_json_payload(payload)

    def _normalize_dataframe(self, dataframe: pd.DataFrame) -> List[Dict[str, Any]]:
        dataframe = dataframe.where(pd.notna(dataframe), None)
        records = dataframe.to_dict(orient="records")
        return [self._validate_record(record) for record in records]

    def _normalize_json_payload(self, payload: Any) -> List[Dict[str, Any]]:
        if isinstance(payload, dict) and "logs" in payload:
            payload = payload["logs"]
        if isinstance(payload, dict):
            payload = [payload]
        if not isinstance(payload, list):
            raise ValueError("JSON payload must contain a log object or a list of logs.")
        return [self._validate_record(record) for record in payload]

    def _validate_record(self, record: Dict[str, Any]) -> Dict[str, Any]:
        normalized = {
            key: (None if pd.isna(value) else value)
            for key, value in dict(record).items()
        }
        if not normalized.get("username") and normalized.get("user"):
            normalized["username"] = normalized.get("user")
        if not normalized.get("user_id"):
            normalized["user_id"] = normalized.get("user_id") or f"user-{(normalized.get('username') or 'unknown').lower()}"
        if not normalized.get("action"):
            normalized["action"] = self._guess_action(normalized)
        if not normalized.get("event_type"):
            normalized["event_type"] = "authentication" if normalized["action"] in {"login", "logout", "failed_login"} else "application_access"
        if not normalized.get("status"):
            normalized["status"] = "failure" if normalized["action"] == "failed_login" else "success"
        model = UnifiedLogRecord.model_validate(normalized)
        return model.to_event_dict()

    def _guess_action(self, record: Dict[str, Any]) -> str:
        status = str(record.get("status") or "").lower()
        event_type = str(record.get("event_type") or "").lower()
        file_accessed = str(record.get("file_accessed") or "").lower()
        download_size = float(record.get("download_size") or 0)
        if "deny" in status or "denied" in status:
            return "denied"
        if event_type == "authentication" and "fail" in status:
            return "failed_login"
        if download_size > 0:
            return "download"
        if file_accessed:
            return "access"
        if event_type == "authentication":
            return "login"
        return "access"
