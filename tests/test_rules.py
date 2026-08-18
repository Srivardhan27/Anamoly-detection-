import pytest
import pandas as pd
from src.rules.sigma_engine import SigmaRuleEngine
from src.rules.sigma_converter import SigmaConverter
from config.settings import RULES_DIR

def test_sigma_engine_evaluation():
    engine = SigmaRuleEngine()
    assert len(engine.rules) >= 8

    test_df = pd.DataFrame([{
        "timestamp": "2026-08-18 10:00:00",
        "event_id": 1,
        "computer": "FINANCE-PC04",
        "user": "CORP\\a.davis",
        "image": r"C:\Windows\System32\rundll32.exe",
        "command_line": r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 672 C:\Windows\Tasks\lsass.dmp full",
        "parent_image": r"C:\Windows\System32\cmd.exe",
        "parent_command_line": "",
        "process_id": 100,
        "parent_process_id": 90,
        "target_filename": "",
        "source_ip": "",
        "destination_ip": "",
        "destination_port": 0,
        "logon_type": "",
        "hashes": "",
        "log_source": "Microsoft-Windows-Sysmon/Operational"
    }])

    hits = engine.evaluate_dataframe(test_df)
    assert len(hits) >= 1
    assert hits[0]["rule_title"] == "LSASS Memory Dump via Comsvcs DLL or ProcDump"
    assert "T1003.001" in hits[0]["mitre_ids"]

def test_sigma_converter():
    converter = SigmaConverter()
    rule_file = list(RULES_DIR.glob("*.yml"))[0]
    splunk_q = converter.convert_rule_file(rule_file, "splunk")
    assert "index=" in splunk_q or "|" in splunk_q
