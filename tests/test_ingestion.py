import pytest
import pandas as pd
from src.ingestion.normalizer import LogNormalizer
from src.ingestion.attack_simulator import AttackSimulator
from config.settings import SCHEMA_COLUMNS

def test_log_normalizer_schema():
    raw_data = pd.DataFrame([{
        "Utc_Time": "2026-08-18 10:00:00",
        "EventID": 1,
        "HostName": "TEST-HOST",
        "UserName": "test_user",
        "CmdLine": "whoami",
        "Image_Path": "C:\\Windows\\System32\\whoami.exe"
    }])
    
    normalized_df = LogNormalizer.normalize_dataframe(raw_data)
    assert not normalized_df.empty
    assert list(normalized_df.columns) == SCHEMA_COLUMNS
    assert normalized_df.iloc[0]["computer"] == "TEST-HOST"
    assert normalized_df.iloc[0]["user"] == "test_user"
    assert normalized_df.iloc[0]["event_id"] == 1

def test_attack_simulator():
    sim = AttackSimulator(seed=123)
    df = sim.generate_dataset(num_normal_events=100)
    assert len(df) > 100
    assert "computer" in df.columns
    assert any(df["image"].str.contains("rundll32", case=False))
