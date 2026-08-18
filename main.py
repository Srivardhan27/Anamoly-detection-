import argparse
import sys
import os
import subprocess
from pathlib import Path

# Force UTF-8 encoding for stdout on Windows console
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

from config.settings import DB_PATH, RULES_DIR
from src.ingestion.normalizer import LogNormalizer
from src.ingestion.attack_simulator import AttackSimulator
from src.ingestion.evtx_parser import EVTXParser
from src.rules.sigma_engine import SigmaRuleEngine
from src.rules.sigma_converter import SigmaConverter
from src.ml.anomaly_detector import IsolationForestAnomalyDetector
from src.correlation.risk_scorer import UnifiedRiskScorer
from src.correlation.incident_clusterer import IncidentClusterer
from src.llm_summary.analyst_note import SOCAnalystNoteGenerator

def run_pipeline():
    """Runs full detection engineering & anomaly correlation pipeline end-to-end."""
    print("=" * 70)
    print("[+] BEHAVIORAL ANOMALY DETECTION PIPELINE FOR SIEM LOGS")
    print("=" * 70)

    # Step 1: Ingest Data
    print("\n[1/5] Ingesting Telemetry & Normalizing Logs...")
    df = LogNormalizer.load_from_sqlite(DB_PATH)
    if df.empty:
        print("[!] Database empty. Generating baseline & attack simulation logs...")
        sim = AttackSimulator()
        df = sim.generate_dataset(num_normal_events=1200)
    print(f"     Loaded {len(df):,} normalized events.")

    # Step 2: Rule Engine
    print("\n[2/5] Evaluating Rule-Based Sigma Detections...")
    engine = SigmaRuleEngine()
    sigma_hits = engine.evaluate_dataframe(df)
    print(f"     Triggered {len(sigma_hits)} rule hits across {len(engine.rules)} Sigma YAML rules.")

    # Step 3: ML Anomaly Detector
    print("\n[3/5] Running Unsupervised Isolation Forest Anomaly Model...")
    detector = IsolationForestAnomalyDetector()
    df_scored, _ = detector.fit_predict(df)
    anomalies_count = len(df_scored[df_scored["is_anomaly"]])
    print(f"     Flagged {anomalies_count} statistical behavioral anomalies.")

    # Step 4: Correlation & Risk Scoring
    print("\n[4/5] Merging Risk Scores & Clustering Incidents...")
    scorer = UnifiedRiskScorer()
    df_risk = scorer.calculate_event_risk_scores(df_scored, sigma_hits)
    
    clusterer = IncidentClusterer()
    incidents, metrics = clusterer.cluster_incidents(df_risk)
    
    print(f"     Total Raw Alerts:       {metrics['raw_alerts']}")
    print(f"     Correlated Incidents:   {metrics['incidents']}")
    print(f"     Alert Noise Reduction:  {metrics['reduction_pct']}%")

    # Step 5: Incident Reports
    print("\n[5/5] Generating SOC Analyst Incident Summaries...\n")
    note_gen = SOCAnalystNoteGenerator()
    for inc in incidents:
        print("-" * 60)
        print(f"[*] INCIDENT: {inc['incident_id']} | Host: {inc['computer']} | Risk Score: {inc['max_risk_score']} | Severity: {inc['severity']}")
        print(f"   Target User:     {inc['user']}")
        print(f"   Matched Rules:   {', '.join(inc['rules_triggered'])}")
        print(f"   MITRE ATT&CK:   {', '.join(inc['mitre_techniques'])}")
        print(f"   Correlated Timeline: {len(inc['timeline'])} events")
    print("=" * 70)

def generate_demo():
    print("[+] Generating fresh attack simulation dataset...")
    sim = AttackSimulator()
    df = sim.generate_dataset(num_normal_events=1500)
    print(f"[+] Done. Created {len(df)} events in SQLite database & synthetic CSV.")

def convert_rules():
    print("[+] Transpiling Sigma YAML rules to Splunk & Elastic queries...\n")
    converter = SigmaConverter()
    results = converter.convert_all_rules()
    for fname, qdict in results.items():
        print(f"Rule: {fname}")
        print(f"  Splunk:  {qdict['splunk']}")
        print(f"  Elastic: {qdict['elastic']}\n")

def launch_dashboard():
    print("[+] Launching Streamlit SOC Analyst Dashboard...")
    app_path = Path("dashboard/app.py").resolve()
    subprocess.run(["streamlit", "run", str(app_path)])

def main():
    parser = argparse.ArgumentParser(description="Behavioral Anomaly Detection Pipeline CLI")
    parser.add_argument("--run", action="store_true", help="Run end-to-end detection pipeline")
    parser.add_argument("--generate-demo", action="store_true", help="Generate synthetic attack logs")
    parser.add_argument("--convert-rules", action="store_true", help="Transpile Sigma rules to SIEM queries")
    parser.add_argument("--dashboard", action="store_true", help="Launch Streamlit SOC dashboard")

    args = parser.parse_args()

    if args.generate_demo:
        generate_demo()
    elif args.convert_rules:
        convert_rules()
    elif args.dashboard:
        launch_dashboard()
    else:
        run_pipeline()

if __name__ == "__main__":
    main()
