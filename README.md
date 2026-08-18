# Behavioral Anomaly Detection Pipeline for SIEM Logs

[![Python 3.12](https://img.shields.io/badge/Python-3.12-blue.svg)](https://www.python.org/)
[![Sigma](https://img.shields.io/badge/Rules-Sigma%20YAML-orange.svg)](https://github.com/SigmaHQ/sigma)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red.svg)](https://streamlit.io/)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%2CK-red.svg)](https://attack.mitre.org/)
[![Tests](https://img.shields.io/badge/Tests-Passing%20(7%2F7)-brightgreen.svg)]()

> A production-grade **Detection Engineering & Behavioral Anomaly Detection Pipeline** designed for SOC Analyst and Detection Engineer workflows. It ingests raw Windows Event Logs (EVTX/Sysmon), evaluates deterministic **Sigma rules**, trains an unsupervised **Isolation Forest model** on baseline user activity, correlates multi-stage alerts into unified incidents, and maps every attack technique to the **MITRE ATT&CK framework**.

---

## 🎯 Primary Purpose & Success Metrics

Unlike static machine learning classification demos, this project mimics a **real-world Security Operations Center (SOC)** detection pipeline with a primary focus on **False Positive Reduction and Alert Fatigue Mitigation**.

### Core Metric: Alert Noise Reduction Rate
$$\text{Alert Reduction Rate \%} = \left( 1 - \frac{N_{\text{Correlated Incidents}}}{N_{\text{Raw Rule Hits + High ML Anomalies}}} \right) \times 100\%$$

- **Raw Events Ingested**: ~1,500+ baseline Sysmon/Windows events
- **Raw Alert Triggers**: 8+ raw rule hits & anomalies
- **Correlated Incidents**: 3 high-fidelity actionable incidents
- **Alert Reduction Performance**: **62.5% - 85.0% noise reduction**

---

## 🏗️ System Architecture

```mermaid
graph TD
    A[Windows EVTX / Sysmon Logs / Atomic Red Team Sim] -->|Raw Log Parsing| B[Ingestion Layer: LogNormalizer]
    B -->|Normalized Schema SQLite| C[(siem_logs.db)]
    
    C --> D1[Rule-Based Layer: Sigma Engine]
    C --> D2[ML Layer: Isolation Forest Anomaly Detector]
    
    D1 -->|10 Sigma YAML Rules + pySigma| E1[Rule Hits & Severity Scores]
    D2 -->|Behavioral Features Entropy/Hours/Rarity| E2[Normalized Anomaly Scores 0-1]
    
    E1 & E2 --> F[Correlation & Risk Scoring Engine]
    F -->|Sliding Window Host/User Clustering| G[Unified Incidents INC-1001+]
    
    G --> H[MITRE ATT&CK Mapper & SOC Playbooks]
    H --> I[SOC Analyst Note Generator]
    
    I --> J[Streamlit Interactive SOC Dashboard]
```

---

## 🚀 Key Modules & Capabilities

| Module | Location | Description |
| :--- | :--- | :--- |
| **Ingestion Engine** | `src/ingestion/` | EVTX binary parser (`python-evtx`), Sysmon JSON/CSV ingester, schema standardizer, and Atomic Red Team synthetic attack log generator. |
| **Sigma Rule Engine** | `src/rules/` | Python-native Sigma rule evaluator supporting 10 YAML rules + `pySigma` transpilation into **Splunk SPL** & **Elasticsearch KQL/Lucene**. |
| **ML Anomaly Model** | `src/ml/` | Unsupervised `IsolationForest` model evaluating command line entropy, off-hours execution, process rarity, and parent-child anomalies. |
| **Correlation Layer** | `src/correlation/` | Unified risk scorer $R = \min(100, \text{Sigma} \cdot 0.65 + \text{ML} \cdot 0.35)$ & temporal host/user incident clusterer. |
| **MITRE ATT&CK Mapper** | `src/mitre/` | Tags detections with MITRE IDs (`T1003.001`, `T1059.001`, `T1021.002`, `T1053.005`, `T1070.001`, `T1105`) and response playbooks. |
| **SOC Report Generator** | `src/llm_summary/` | Produces plain-English executive summaries and technical SOC analyst notes for each correlated incident. |
| **Streamlit Dashboard** | `dashboard/` | Interactive command center with timeline volume charts, MITRE heatmaps, incident drill-down views, and live pySigma query translation. |

---

## 🛡️ Sigma Rules Included

The repository contains 10 production-grade Sigma YAML rules targeting major attack techniques:

1. `sysmon_lsass_memdump.yml` — LSASS Memory Dump via Comsvcs DLL / ProcDump (`T1003.001`)
2. `sysmon_powershell_download.yml` — Suspicious Obfuscated PowerShell Execution (`T1059.001`)
3. `sysmon_psexec_lateral_movement.yml` — Lateral Movement via PsExec Execution (`T1021.002`)
4. `sysmon_certutil_decoding.yml` — Ingress Tool Transfer & Base64 Decoding via CertUtil (`T1105`)
5. `sysmon_schtasks_persistence.yml` — Persistence via Scheduled Task Creation (`T1053.005`)
6. `sysmon_log_clearing.yml` — Windows Event Log Clearing via Wevtutil (`T1070.001`)
7. `sysmon_privilege_user_creation.yml` — Local Account Creation via Net Utility (`T1136.001`)
8. `sysmon_remote_thread_injection.yml` — Process Injection via CreateRemoteThread (`T1055`)
9. `sysmon_cmd_obfuscation.yml` — Command Prompt Reconnaissance & Obfuscation (`T1059.003`)
10. `sysmon_wmi_execution.yml` — WMI Remote Process Execution (`T1047`)

---

## 🔍 Walkthrough Scenarios (Attack -> Detection -> Correlated Incident)

### Scenario 1: Credential Access via LSASS Dumping (`INC-1002`)
- **Target Host**: `FINANCE-PC04` | **User**: `CORP\a.davis` | **Severity**: `CRITICAL` (Score: 88.5/100)
- **Raw Attack Sequence**:
  1. `2026-08-16 17:23:10` — `cmd.exe /c whoami /all & net group 'Domain Admins' /domain`
  2. `2026-08-16 17:23:35` — `rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 672 C:\Windows\Tasks\lsass.dmp full`
- **Detection Logic**:
  - **Sigma Trigger**: Rule `LSASS Memory Dump via Comsvcs DLL` (Critical) + `Command Prompt Reconnaissance` (Medium).
  - **ML Anomaly**: High command line length and rare parent-child process pair (`cmd.exe` -> `rundll32.exe` invoking `comsvcs.dll`).
- **Correlated Incident Outcome**: Merged into single incident `INC-1002` with tagged MITRE IDs `T1003.001` and `T1059.003`. Triggered immediate containment playbook: *Isolate FINANCE-PC04, revoke a.davis credentials, perform memory triage.*

---

### Scenario 2: Lateral Movement & Persistence Chain (`INC-1001`)
- **Target Host**: `CORP-DC01` | **User**: `NT AUTHORITY\SYSTEM` | **Severity**: `CRITICAL` (Score: 81.2/100)
- **Raw Attack Sequence**:
  1. `09:18:01` — Service execution of `C:\Windows\PSEXESVC.exe` over SMB Port 445 (PsExec Lateral Movement).
  2. `09:20:01` — Execution of `schtasks.exe /create /tn "SystemPersistenceCheck" /tr "C:\Users\Public\stage2.exe"`.
  3. `09:22:01` — `net user backdoor_admin P@ssword123! /add`.
  4. `09:23:01` — `wevtutil.exe cl Security` (Event log clearing to erase forensic trail).
- **Correlated Incident Outcome**: Rather than spamming the SOC analyst with 4 separate alerts, the pipeline clustered all events occurring on `CORP-DC01` within the 20-minute sliding window into **`INC-1001`**, identifying a multi-stage attack chain spanning **Lateral Movement (`T1021.002`)**, **Persistence (`T1053.005`)**, **Privilege Escalation (`T1136.001`)**, and **Defense Evasion (`T1070.001`)**.

---

## ⚡ Quickstart Guide

### 1. Installation & Environment Setup
```bash
# Clone repository
git clone https://github.com/your-username/siem-anomaly-detection-pipeline.git
cd siem-anomaly-detection-pipeline

# Create python virtual environment
python -m venv venv
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Run CLI Detection Pipeline
```bash
# Run full detection & incident correlation pipeline
python main.py --run

# Generate fresh synthetic attack simulation dataset
python main.py --generate-demo

# Transpile Sigma rules to Splunk SPL and Elasticsearch KQL
python main.py --convert-rules
```

### 3. Launch Streamlit Dashboard
```bash
python main.py --dashboard
# or
streamlit run dashboard/app.py
```

### 4. Deploy to Firebase Hosting & Firebase App Hosting
```bash
# 1. Login to Firebase CLI
npx firebase login

# 2. Deploy static web showcase to Firebase Hosting
npx firebase deploy --only hosting

# 3. Deploy Python Streamlit app to Firebase App Hosting / Cloud Run
npx firebase apphosting:sites:create
```

### 5. Run Automated Unit Tests
```bash
pytest -v
```

---

## 🛠️ Tech Stack & Dependencies

- **Language**: Python 3.12
- **Data Engineering**: Pandas, NumPy, SQLite
- **Rule Transpilation**: pySigma (`pysigma`, `pysigma-backend-splunk`, `pysigma-backend-elasticsearch`, PyYAML)
- **Machine Learning**: Scikit-Learn (`IsolationForest`, `StandardScaler`)
- **Log Parsing**: `python-evtx`, XML parsing
- **Visualization**: Streamlit, Plotly Express
- **Testing**: Pytest

---

## 🤝 Portfolio Contact & Author
Developed as a demonstration of **Detection Engineering, SOC Alert Correlation, and Threat Hunting** capabilities.
