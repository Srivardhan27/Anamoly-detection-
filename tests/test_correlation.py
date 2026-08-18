import pytest
import pandas as pd
from src.correlation.risk_scorer import UnifiedRiskScorer
from src.correlation.incident_clusterer import IncidentClusterer

def test_unified_risk_scorer_and_clustering():
    df_test = pd.DataFrame([
        {
            "timestamp": "2026-08-18 10:00:00",
            "computer": "HOST-01",
            "user": "admin",
            "image": r"C:\Windows\PSEXESVC.exe",
            "command_line": r"PSEXESVC.exe",
            "anomaly_score": 0.8,
            "is_anomaly": True
        },
        {
            "timestamp": "2026-08-18 10:05:00",
            "computer": "HOST-01",
            "user": "admin",
            "image": r"C:\Windows\System32\schtasks.exe",
            "command_line": r"schtasks /create /tn 'persistence'",
            "anomaly_score": 0.7,
            "is_anomaly": True
        }
    ])

    sigma_hits = [
        {
            "event_index": 0,
            "rule_title": "Lateral Movement via PsExec Execution",
            "severity_score": 75,
            "mitre_ids": ["T1021.002"]
        },
        {
            "event_index": 1,
            "rule_title": "Persistence via Scheduled Task Creation",
            "severity_score": 75,
            "mitre_ids": ["T1053.005"]
        }
    ]

    scorer = UnifiedRiskScorer()
    df_risk = scorer.calculate_event_risk_scores(df_test, sigma_hits)
    
    assert df_risk.iloc[0]["unified_risk_score"] > 60
    assert df_risk.iloc[0]["risk_level"] in ["HIGH", "CRITICAL"]

    clusterer = IncidentClusterer(time_window_minutes=15)
    incidents, metrics = clusterer.cluster_incidents(df_risk)

    assert len(incidents) == 1
    assert incidents[0]["computer"] == "HOST-01"
    assert len(incidents[0]["rules_triggered"]) == 2
    assert metrics["reduction_pct"] == 50.0
