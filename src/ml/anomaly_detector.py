import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from typing import Dict, Any, Tuple
from config.settings import ML_CONFIG
from src.ml.feature_extractor import BehavioralFeatureExtractor

class IsolationForestAnomalyDetector:
    """
    Unsupervised Isolation Forest model for baseline behavioral anomaly detection in SIEM logs.
    """

    def __init__(self, contamination: float = ML_CONFIG["contamination"], n_estimators: int = ML_CONFIG["n_estimators"]):
        self.contamination = contamination
        self.n_estimators = n_estimators
        self.feature_extractor = BehavioralFeatureExtractor()
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            contamination=self.contamination,
            n_estimators=self.n_estimators,
            random_state=ML_CONFIG["random_state"]
        )
        self.is_fitted = False

    def fit_predict(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, np.ndarray]:
        """
        Extracts features, fits Isolation Forest model on baseline data, and attaches
        raw and normalized anomaly scores to the DataFrame.
        """
        if df.empty:
            df["anomaly_score"] = 0.0
            df["is_anomaly"] = False
            return df, np.array([])

        X, feature_names = self.feature_extractor.extract_features(df)
        X_scaled = self.scaler.fit_transform(X)

        self.model.fit(X_scaled)
        self.is_fitted = True

        # Isolation Forest decision_function returns negative values for anomalies, positive for normal
        raw_scores = self.model.decision_function(X_scaled)
        predictions = self.model.predict(X_scaled) # -1 for anomaly, 1 for normal

        # Convert raw decision score to normalized anomaly score in range [0.0, 1.0]
        # More negative decision_function => higher anomaly score
        min_s, max_s = raw_scores.min(), raw_scores.max()
        if max_s != min_s:
            norm_anomaly_score = 1.0 - ((raw_scores - min_s) / (max_s - min_s))
        else:
            norm_anomaly_score = np.zeros_like(raw_scores)

        df_result = df.copy()
        df_result["anomaly_score"] = np.round(norm_anomaly_score, 4)
        df_result["is_anomaly"] = (predictions == -1) | (df_result["anomaly_score"] >= ML_CONFIG["high_anomaly_threshold"])

        return df_result, norm_anomaly_score

    def get_feature_importances(self, df: pd.DataFrame) -> Dict[str, float]:
        """Calculates relative variance contribution of feature columns for model explainability."""
        X, feature_names = self.feature_extractor.extract_features(df)
        variances = np.var(X, axis=0)
        total_var = np.sum(variances) if np.sum(variances) > 0 else 1.0
        importances = {name: round(float(v / total_var), 4) for name, v in zip(feature_names, variances)}
        return dict(sorted(importances.items(), key=lambda x: x[1], reverse=True))
