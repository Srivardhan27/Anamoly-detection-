import sys
import os
from pathlib import Path

# Add project root to Python path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime

from config.settings import DB_PATH, RULES_DIR
from src.ingestion.normalizer import LogNormalizer
from src.ingestion.attack_simulator import AttackSimulator
from src.ingestion.evtx_parser import EVTXParser
from src.rules.sigma_engine import SigmaRuleEngine
from src.rules.sigma_converter import SigmaConverter
from src.ml.anomaly_detector import IsolationForestAnomalyDetector
from src.correlation.risk_scorer import UnifiedRiskScorer
from src.correlation.incident_clusterer import IncidentClusterer
from src.mitre.attck_mapper import MITREAttackMapper
from src.llm_summary.analyst_note import SOCAnalystNoteGenerator

# Streamlit Page Config
st.set_page_config(
    page_title="SOC Behavioral Anomaly Detection & Incident Response Pipeline",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Helper Function: Run Pipeline & Cache Results
@st.cache_data(show_spinner=False)
def run_detection_pipeline():
    # 1. Ingest Data from SQLite or generate synthetic
    df = LogNormalizer.load_from_sqlite(DB_PATH)
    if df.empty:
        sim = AttackSimulator()
        df = sim.generate_dataset(num_normal_events=1200)

    # 2. Rule Detection
    engine = SigmaRuleEngine()
    sigma_hits = engine.evaluate_dataframe(df)

    # 3. ML Anomaly Detection
    detector = IsolationForestAnomalyDetector()
    df_scored, anomaly_scores = detector.fit_predict(df)
    importances = detector.get_feature_importances(df)

    # 4. Risk Scoring
    scorer = UnifiedRiskScorer()
    df_risk = scorer.calculate_event_risk_scores(df_scored, sigma_hits)

    # 5. Incident Clustering
    clusterer = IncidentClusterer()
    incidents, metrics = clusterer.cluster_incidents(df_risk)

    return df_risk, sigma_hits, incidents, metrics, importances

# Load Pipeline Data
with st.spinner("Executing Detection & Correlation Engine..."):
    df_risk, sigma_hits, incidents, metrics, feature_importances = run_detection_pipeline()

# --- SIDEBAR ---
st.sidebar.title("🛡️ SIEM Detection Pipeline")
st.sidebar.markdown("**SOC & Detection Engineering Suite**")
st.sidebar.divider()

st.sidebar.subheader("📊 Primary Success Metrics")
st.sidebar.metric("Raw Events Ingested", f"{metrics.get('total_raw_events', 0):,}")
st.sidebar.metric("Raw Alert Triggers", f"{metrics.get('raw_alerts', 0)}")
st.sidebar.metric("Correlated Incidents", f"{metrics.get('incidents', 0)}")
st.sidebar.metric("Alert Noise Reduction", f"{metrics.get('reduction_pct', 0.0)}%", delta="Fatigue Reduced")

st.sidebar.divider()
st.sidebar.markdown("### 🎛️ Pipeline Settings")
time_window = st.sidebar.slider("Correlation Window (Mins)", 5, 60, 20)
risk_thresh = st.sidebar.slider("Critical Risk Cutoff", 30, 90, 70)

# --- MAIN DASHBOARD TITLE ---
st.title("🛡️ Behavioral Anomaly Detection & SIEM Alert Correlation Engine")
st.caption("A SOC Detection Engineering pipeline combining Sigma Rules, Isolation Forest ML Anomalies, and MITRE ATT&CK Mapping.")

# Top KPI Metric Cards
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Ingested Logs", f"{len(df_risk):,}")
col2.metric("Sigma Hits", f"{len(sigma_hits)}")
col3.metric("ML Anomalies", f"{len(df_risk[df_risk['is_anomaly']])}")
col4.metric("Correlated Incidents", f"{len(incidents)}")
col5.metric("Alert Reduction Rate", f"{metrics.get('reduction_pct', 0.0)}%", delta_color="normal")

st.divider()

# Dashboard Tabs
tab1, tab2, tab3, tab4 = st.tabs([
    "🚨 Incident Command Center", 
    "📈 Threat Analytics & MITRE ATT&CK", 
    "📜 Sigma Rules & SIEM Converter", 
    "🧪 Log Ingestion & Lab Simulator"
])

# --- TAB 1: INCIDENT COMMAND CENTER ---
with tab1:
    st.subheader("Incident Drill-Down & SOC Analyst Report")
    
    if not incidents:
        st.info("No correlated incidents detected in current dataset.")
    else:
        inc_options = [f"{inc['incident_id']} | Host: {inc['computer']} | Risk: {inc['max_risk_score']} | Sev: {inc['severity']}" for inc in incidents]
        selected_option = st.selectbox("Select Correlated Incident to Investigate:", inc_options)
        
        selected_inc_id = selected_option.split(" | ")[0]
        selected_inc = next((inc for inc in incidents if inc['incident_id'] == selected_inc_id), incidents[0])

        col_a, col_b = st.columns([1, 2])
        
        with col_a:
            st.markdown(f"### Incident {selected_inc['incident_id']}")
            st.markdown(f"**Severity**: `{selected_inc['severity']}`")
            st.markdown(f"**Unified Risk Score**: `{selected_inc['max_risk_score']} / 100`")
            st.markdown(f"**Target Computer**: `{selected_inc['computer']}`")
            st.markdown(f"**Target Account**: `{selected_inc['user']}`")
            st.markdown(f"**First Seen**: `{selected_inc['start_time']}`")
            st.markdown(f"**Last Seen**: `{selected_inc['end_time']}`")
            
            st.markdown("**Matched Sigma Rules:**")
            for r in selected_inc.get("rules_triggered", []):
                st.error(f"• {r}")
                
            st.markdown("**MITRE ATT&CK Techniques:**")
            for m in selected_inc.get("mitre_techniques", []):
                st.warning(f"• {m}")

        with col_b:
            note_gen = SOCAnalystNoteGenerator()
            report_md = note_gen.generate_incident_report(selected_inc)
            st.markdown(report_md)

        st.divider()
        st.markdown("### 🔍 Raw Correlated Log Telemetry")
        st.dataframe(
            selected_inc["events_df"][["timestamp", "event_id", "computer", "user", "image", "command_line", "matched_sigma_rules", "unified_risk_score"]],
            use_container_width=True
        )

# --- TAB 2: THREAT ANALYTICS ---
with tab2:
    st.subheader("Threat Volume Timeline & MITRE ATT&CK Matrix")

    col_t1, col_t2 = st.columns(2)
    
    with col_t1:
        # Time Series chart
        df_time = df_risk.copy()
        df_time["dt"] = pd.to_datetime(df_time["timestamp"])
        df_grouped = df_time.resample("15min", on="dt").size().reset_index(name="event_count")
        
        fig_timeline = px.line(
            df_grouped, x="dt", y="event_count", 
            title="Log Telemetry Ingestion Volume Over Time",
            labels={"dt": "Timestamp", "event_count": "Event Volume"},
            template="plotly_dark"
        )
        st.plotly_chart(fig_timeline, use_container_width=True)

    with col_t2:
        # Top Triggered MITRE Techniques
        all_techs = []
        for hit in sigma_hits:
            all_techs.extend(hit.get("mitre_ids", []))
        
        if all_techs:
            tech_counts = pd.Series(all_techs).value_counts().reset_index()
            tech_counts.columns = ["Technique", "Hit Count"]
            fig_tech = px.bar(
                tech_counts, x="Technique", y="Hit Count", color="Hit Count",
                title="Top Triggered MITRE ATT&CK Techniques",
                template="plotly_dark"
            )
            st.plotly_chart(fig_tech, use_container_width=True)
        else:
            st.write("No MITRE techniques triggered.")

    st.divider()
    col_t3, col_t4 = st.columns(2)
    
    with col_t3:
        # Risk Score Distribution
        fig_hist = px.histogram(
            df_risk, x="unified_risk_score", nbins=30,
            title="Unified Event Risk Score Distribution",
            labels={"unified_risk_score": "Risk Score (0 - 100)"},
            color_discrete_sequence=["#ef553b"],
            template="plotly_dark"
        )
        st.plotly_chart(fig_hist, use_container_width=True)

    with col_t4:
        # Feature Importance
        df_imp = pd.DataFrame(list(feature_importances.items()), columns=["Feature", "Variance Importance"]).head(8)
        fig_imp = px.bar(
            df_imp, x="Variance Importance", y="Feature", orientation="h",
            title="Isolation Forest ML Feature Contributions",
            template="plotly_dark"
        )
        st.plotly_chart(fig_imp, use_container_width=True)

# --- TAB 3: SIGMA RULES & SIEM CONVERTER ---
with tab3:
    st.subheader("Sigma Rule Repository & pySigma SIEM Transpiler")
    
    converter = SigmaConverter()
    rule_files = list(RULES_DIR.glob("*.yml"))
    
    if not rule_files:
        st.warning("No Sigma rules found in repository.")
    else:
        selected_file = st.selectbox("Select Sigma Rule YAML File:", [r.name for r in rule_files])
        target_rule_path = RULES_DIR / selected_file
        
        with open(target_rule_path, "r", encoding="utf-8") as f:
            rule_yaml_str = f.read()

        col_r1, col_r2 = st.columns(2)
        
        with col_r1:
            st.markdown("### 📄 Raw Sigma YAML Definition")
            st.code(rule_yaml_str, language="yaml")

        with col_r2:
            st.markdown("### 🔄 Transpiled Production SIEM Queries")
            
            splunk_query = converter.convert_rule_file(target_rule_path, "splunk")
            elastic_query = converter.convert_rule_file(target_rule_path, "elastic")

            st.markdown("#### 🟢 Splunk SPL Query")
            st.code(splunk_query, language="sql")

            st.markdown("#### 🔵 Elasticsearch / KQL Query")
            st.code(elastic_query, language="json")

# --- TAB 4: LAB & SIMULATOR ---
with tab4:
    st.subheader("Atomic Red Team Attack Simulation Lab")
    st.markdown("Generate synthetic Sysmon baseline activity and multi-stage attack scenarios to evaluate pipeline detection accuracy.")

    col_s1, col_s2 = st.columns(2)
    
    with col_s1:
        st.markdown("#### ⚡ Run Fresh Simulation")
        num_events = st.slider("Simulated Normal Events Count", 500, 5000, 1500)
        
        if st.button("🚀 Trigger Attack Simulation Lab", type="primary"):
            with st.spinner("Generating lab attack logs & running detection pipeline..."):
                sim = AttackSimulator()
                sim.generate_dataset(num_normal_events=num_events)
                st.cache_data.clear()
                st.rerun()

    with col_s2:
        st.markdown("#### 📁 Upload EVTX / Sysmon Logs")
        uploaded_file = st.file_uploader("Upload Windows EVTX or Sysmon JSON/CSV Log File", type=["evtx", "json", "csv"])
        if uploaded_file is not None:
            if st.button("Process & Load Custom Log"):
                save_path = Path("data/raw") / uploaded_file.name
                save_path.parent.mkdir(parents=True, exist_ok=True)
                with open(save_path, "wb") as f:
                    f.write(uploaded_file.getbuffer())
                
                parser = EVTXParser()
                if uploaded_file.name.endswith(".evtx"):
                    df_custom = parser.parse_evtx_file(save_path)
                elif uploaded_file.name.endswith(".json"):
                    df_custom = parser.parse_json_log(save_path)
                else:
                    df_custom = parser.parse_csv_log(save_path)

                LogNormalizer.save_to_sqlite(df_custom, DB_PATH)
                st.cache_data.clear()
                st.success(f"Loaded {len(df_custom)} events into SQLite database!")
                st.rerun()

st.divider()
st.caption("Behavioral Anomaly Detection Pipeline for SIEM Logs | Portfolio Project for SOC Analyst & Detection Engineer Roles")
