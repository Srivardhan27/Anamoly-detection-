import pandas as pd
import numpy as np
from typing import List, Dict, Any
from config.settings import CORRELATION_CONFIG

class UnifiedRiskScorer:
    """
    Merges rule-based Sigma severity scores with ML statistical anomaly scores
    into a single unified risk score [0 - 100] for each log event.
    """

    def __init__(self, sigma_weight: float = CORRELATION_CONFIG["sigma_weight"], ml_weight: float = CORRELATION_CONFIG["ml_weight"]):
        self.sigma_weight = sigma_weight
        self.ml_weight = ml_weight

    def calculate_event_risk_scores(self, df_scored: pd.DataFrame, sigma_hits: List[Dict[str, Any]]) -> pd.DataFrame:
        """
        Combines DataFrame ML anomaly scores with Sigma rule hit weights.
        """
        df_risk = df_scored.copy()
        
        # Initialize Sigma score column
        df_risk["sigma_score"] = 0
        df_risk["matched_sigma_rules"] = ""
        df_risk["mitre_techniques"] = ""

        # Map Sigma hits by row index
        index_rule_map = {}
        index_score_map = {}
        index_mitre_map = {}

        for hit in sigma_hits:
            idx = hit["event_index"]
            rule_title = hit["rule_title"]
            sev = hit["severity_score"]
            mitre_ids = hit.get("mitre_ids", [])

            if idx not in index_rule_map:
                index_rule_map[idx] = []
                index_score_map[idx] = 0
                index_mitre_map[idx] = set()

            index_rule_map[idx].append(rule_title)
            index_score_map[idx] = max(index_score_map[idx], sev) # Take highest rule severity
            index_mitre_map[idx].update(mitre_ids)

        # Apply mapped values
        for idx in df_risk.index:
            if idx in index_score_map:
                df_risk.at[idx, "sigma_score"] = index_score_map[idx]
                df_risk.at[idx, "matched_sigma_rules"] = ", ".join(index_rule_map[idx])
                df_risk.at[idx, "mitre_techniques"] = ", ".join(sorted(list(index_mitre_map[idx])))

        # Calculate Unified Risk Score formula:
        # Unified Risk = min(100, (Sigma_Score * sigma_weight) + (ML_Anomaly_Score * 100 * ml_weight))
        ml_points = df_risk["anomaly_score"].fillna(0.0) * 100
        combined_score = (df_risk["sigma_score"] * self.sigma_weight) + (ml_points * self.ml_weight)
        
        df_risk["unified_risk_score"] = np.minimum(100.0, combined_score).round(2)

        # Assign Severity Label
        def assign_severity(score):
            if score >= CORRELATION_CONFIG["high_risk_threshold"]:
                return "CRITICAL"
            elif score >= CORRELATION_CONFIG["medium_risk_threshold"]:
                return "HIGH"
            elif score >= 20:
                return "MEDIUM"
            else:
                return "INFORMATIONAL"

        df_risk["risk_level"] = df_risk["unified_risk_score"].apply(assign_severity)
        return df_risk
