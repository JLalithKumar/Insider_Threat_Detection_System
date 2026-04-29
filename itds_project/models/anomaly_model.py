"""
Isolation Forest wrapper used by the ITDS backend.

The model learns patterns from extracted user behavior features and returns
normalized anomaly scores between 0 and 1.
"""
from __future__ import annotations

import os
import pickle
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler


@dataclass
class ModelMetadata:
    trained: bool
    model_version: str
    sample_count: int
    feature_count: int
    trained_at: str
    message: str


class IsolationForestService:
    """Encapsulates training, loading, and scoring with Isolation Forest."""

    def __init__(self, model_path: str, config: Dict[str, Any]):
        self.model_path = os.path.abspath(model_path)
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        self.feature_columns: List[str] = list(config["ml"]["feature_columns"])
        self.min_training_rows = int(config["ml"].get("min_training_rows", 4))
        self.model = None
        self.scaler = None
        self.model_version = "iforest-v1"
        self._load_model()

    def _load_model(self) -> bool:
        if not os.path.exists(self.model_path):
            return False
        try:
            with open(self.model_path, "rb") as handle:
                payload = pickle.load(handle)
            self.model = payload["model"]
            self.scaler = payload["scaler"]
            self.model_version = payload.get("model_version", self.model_version)
            return True
        except Exception:
            self.model = None
            self.scaler = None
            return False

    def _prepare_dataframe(self, dataframe: pd.DataFrame) -> pd.DataFrame:
        if dataframe.empty:
            return pd.DataFrame(columns=self.feature_columns)
        prepared = dataframe.copy()
        for column in self.feature_columns:
            if column not in prepared.columns:
                prepared[column] = 0
        return prepared[self.feature_columns].fillna(0)

    def train(self, dataframe: pd.DataFrame, config: Dict[str, Any]) -> ModelMetadata:
        prepared = self._prepare_dataframe(dataframe)
        if len(prepared) < self.min_training_rows:
            return ModelMetadata(
                trained=False,
                model_version=self.model_version,
                sample_count=len(prepared),
                feature_count=len(self.feature_columns),
                trained_at=datetime.utcnow().isoformat(),
                message="Not enough feature rows to train the Isolation Forest model yet.",
            )

        self.scaler = StandardScaler()
        scaled = self.scaler.fit_transform(prepared)
        self.model = IsolationForest(
            contamination=float(config["ml"].get("contamination", 0.12)),
            n_estimators=int(config["ml"].get("n_estimators", 200)),
            random_state=int(config["ml"].get("random_state", 42)),
        )
        self.model.fit(scaled)
        self.model_version = "iforest-" + datetime.utcnow().strftime("%Y%m%d%H%M%S")

        with open(self.model_path, "wb") as handle:
            pickle.dump(
                {
                    "model": self.model,
                    "scaler": self.scaler,
                    "feature_columns": self.feature_columns,
                    "model_version": self.model_version,
                },
                handle,
            )

        return ModelMetadata(
            trained=True,
            model_version=self.model_version,
            sample_count=len(prepared),
            feature_count=len(self.feature_columns),
            trained_at=datetime.utcnow().isoformat(),
            message="Isolation Forest model trained successfully.",
        )

    def ensure_model(self, dataframe: pd.DataFrame, config: Dict[str, Any]) -> ModelMetadata:
        if self.model is not None and self.scaler is not None:
            return ModelMetadata(
                trained=True,
                model_version=self.model_version,
                sample_count=len(dataframe),
                feature_count=len(self.feature_columns),
                trained_at=datetime.utcnow().isoformat(),
                message="Existing model loaded.",
            )
        return self.train(dataframe, config)

    def score(self, dataframe: pd.DataFrame) -> List[float]:
        prepared = self._prepare_dataframe(dataframe)
        if prepared.empty:
            return []

        if self.model is None or self.scaler is None:
            # Small fallback: score by normalized distance from the batch median.
            centered = prepared - prepared.median()
            distances = np.linalg.norm(centered.to_numpy(dtype=float), axis=1)
            max_distance = float(max(distances.max(), 1.0))
            return (distances / max_distance).clip(0, 1).tolist()

        scaled = self.scaler.transform(prepared)
        raw_scores = -self.model.decision_function(scaled)
        min_score = float(np.min(raw_scores))
        max_score = float(np.max(raw_scores))
        if max_score - min_score < 1e-9:
            return [0.1 for _ in raw_scores]
        normalized = (raw_scores - min_score) / (max_score - min_score)
        return normalized.clip(0, 1).tolist()

    @staticmethod
    def label_from_score(score: float) -> str:
        if score >= 0.7:
            return "High Risk"
        if score >= 0.4:
            return "Suspicious"
        return "Normal"
