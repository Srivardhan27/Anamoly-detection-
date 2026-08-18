import os
from pathlib import Path

# Base Directory Paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
SYNTHETIC_DATA_DIR = DATA_DIR / "synthetic"
RULES_DIR = BASE_DIR / "rules" / "sigma_rules"
DB_PATH = PROCESSED_DATA_DIR / "siem_logs.db"

# Ensure directories exist
for folder in [RAW_DATA_DIR, PROCESSED_DATA_DIR, SYNTHETIC_DATA_DIR, RULES_DIR]:
    folder.mkdir(parents=True, exist_ok=True)

# Machine Learning Parameters
ML_CONFIG = {
    "contamination": 0.05,        # Expected anomaly ratio in baseline
    "n_estimators": 150,           # Isolation Forest trees
    "random_state": 42,
    "high_anomaly_threshold": 0.70 # Normalized anomaly score threshold
}

# Risk Scoring & Correlation Thresholds
CORRELATION_CONFIG = {
    "time_window_minutes": 20,     # Sliding window for incident clustering
    "high_risk_threshold": 70,     # Critical Incident Threshold (0-100)
    "medium_risk_threshold": 40,   # Warning Incident Threshold
    "sigma_weight": 0.65,          # Weight for rule detections
    "ml_weight": 0.35              # Weight for ML anomalies
}

# Standard Normalized Schema Column Definitions
SCHEMA_COLUMNS = [
    "timestamp",
    "event_id",
    "computer",
    "user",
    "image",
    "command_line",
    "parent_image",
    "parent_command_line",
    "process_id",
    "parent_process_id",
    "target_filename",
    "source_ip",
    "destination_ip",
    "destination_port",
    "logon_type",
    "hashes",
    "log_source"
]
