import pytest
import pandas as pd
from src.ml.feature_extractor import BehavioralFeatureExtractor
from src.ml.anomaly_detector import IsolationForestAnomalyDetector

def test_feature_extractor():
    extractor = BehavioralFeatureExtractor()
    text_entropy = extractor.calculate_shannon_entropy("JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAGABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACA")
    assert text_entropy > 3.5

def test_isolation_forest_detector():
    sim_data = []
    for i in range(100):
        sim_data.append({
            "timestamp": "2026-08-18 10:00:00",
            "computer": "WORKSTATION-01",
            "user": "j.doe",
            "image": r"C:\Windows\System32\svchost.exe",
            "command_line": r"C:\Windows\System32\svchost.exe -k netsvcs",
            "parent_image": r"C:\Windows\System32\services.exe",
            "destination_port": 443,
            "logon_type": "2"
        })
    # Add outlier
    sim_data.append({
        "timestamp": "2026-08-18 03:15:00",
        "computer": "WORKSTATION-01",
        "user": "j.doe",
        "image": r"C:\Users\Public\unknown.exe",
        "command_line": r"powershell -nop -w hidden -enc JABjAGwAaQBl...",
        "parent_image": r"C:\Windows\System32\cmd.exe",
        "destination_port": 4444,
        "logon_type": "3"
    })

    df = pd.DataFrame(sim_data)
    detector = IsolationForestAnomalyDetector()
    df_scored, scores = detector.fit_predict(df)

    assert "anomaly_score" in df_scored.columns
    # Outlier row should have higher anomaly score than normal svchost row
    assert df_scored.iloc[-1]["anomaly_score"] > df_scored.iloc[0]["anomaly_score"]
