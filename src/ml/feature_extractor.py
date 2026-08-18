import math
import numpy as np
import pandas as pd
from typing import Tuple, List

class BehavioralFeatureExtractor:
    """
    Extracts statistical & behavioral features from normalized SIEM log events for ML anomaly detection.
    """

    @staticmethod
    def calculate_shannon_entropy(text: str) -> float:
        """Calculates Shannon Entropy of a string to detect encoded/obfuscated command lines."""
        if not text:
            return 0.0
        prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
        entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
        return round(entropy, 4)

    def extract_features(self, df: pd.DataFrame) -> Tuple[np.ndarray, List[str]]:
        """
        Transforms raw log DataFrame into numerical feature matrix X.
        Returns (feature_matrix, feature_names).
        """
        if df.empty:
            return np.array([]), []

        df_feat = df.copy()

        # Datetime features
        dt_series = pd.to_datetime(df_feat["timestamp"], errors="coerce").fillna(pd.Timestamp.now())
        df_feat["hour"] = dt_series.dt.hour
        df_feat["dayofweek"] = dt_series.dt.dayofweek
        
        # Off-hours flag (outside 8 AM - 6 PM)
        df_feat["is_off_hours"] = ((df_feat["hour"] < 8) | (df_feat["hour"] > 18)).astype(int)

        # Command line features
        cmd_series = df_feat["command_line"].astype(str)
        df_feat["cmd_length"] = cmd_series.apply(len)
        df_feat["cmd_entropy"] = cmd_series.apply(self.calculate_shannon_entropy)
        df_feat["has_encoded_flag"] = cmd_series.str.contains(r"-enc|-encodedcommand|b64|base64", case=False, regex=True).astype(int)
        df_feat["has_http_flag"] = cmd_series.str.contains(r"http://|https://", case=False, regex=True).astype(int)

        # Rarity features based on image occurrence frequency
        image_counts = df_feat["image"].value_counts(normalize=True).to_dict()
        df_feat["image_frequency"] = df_feat["image"].map(image_counts).fillna(0.0)
        df_feat["is_rare_image"] = (df_feat["image_frequency"] < 0.02).astype(int)

        # Parent-Child relationship frequency
        df_feat["parent_child_pair"] = df_feat["parent_image"].astype(str) + " -> " + df_feat["image"].astype(str)
        pc_counts = df_feat["parent_child_pair"].value_counts(normalize=True).to_dict()
        df_feat["pc_frequency"] = df_feat["parent_child_pair"].map(pc_counts).fillna(0.0)
        df_feat["is_rare_pc_pair"] = (df_feat["pc_frequency"] < 0.01).astype(int)

        # Network destination port features
        df_feat["dest_port"] = pd.to_numeric(df_feat["destination_port"], errors="coerce").fillna(0)
        df_feat["is_unusual_port"] = (~df_feat["dest_port"].isin([0, 80, 443, 53, 139, 445])).astype(int)

        # Logon type features
        logon_series = df_feat["logon_type"].astype(str)
        df_feat["is_network_logon"] = (logon_series == "3").astype(int)

        feature_cols = [
            "hour",
            "dayofweek",
            "is_off_hours",
            "cmd_length",
            "cmd_entropy",
            "has_encoded_flag",
            "has_http_flag",
            "image_frequency",
            "is_rare_image",
            "pc_frequency",
            "is_rare_pc_pair",
            "is_unusual_port",
            "is_network_logon"
        ]

        X = df_feat[feature_cols].values
        return X, feature_cols
