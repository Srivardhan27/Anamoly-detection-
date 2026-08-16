# CyberSentinel – Firebase-Hosted AI Cybersecurity Threat Analysis Platform

CyberSentinel is an enterprise-grade AI Cybersecurity Threat Analysis and SOC Operations platform designed for real-time threat intelligence monitoring, automated security log parsing, rule-based anomaly detection, normalized CVE vulnerability scoring, MITRE ATT&CK TTP mapping, multi-stage threat correlation, AI-assisted threat reasoning, and PDF security report generation.

Built with React.js, Vite, Tailwind CSS, Firebase (Auth, Firestore, Hosting, Cloud Functions), Recharts, and Lucide icons, CyberSentinel is hosted on Firebase Hosting with server-side processing powered by Cloud Functions.

---

## Key Modules & Capabilities

1. **Authentication & RBAC**:
   - Integrated Firebase Authentication (Email/Password, Registration, Password Reset, Logout).
   - Role-Based Access Control (`Admin`, `Security Analyst`, `Viewer`) with protected route guards.

2. **SOC Dashboard**:
   - Real-time operational metric cards: Total Alerts, Critical Alerts, High-Risk Alerts, Active Incidents, Vulnerability Count, Suspicious IOCs, and Global Risk Index (0-100 gauge).
   - Interactive Recharts velocity area chart, severity donut distribution, top MITRE techniques bar chart, and active alerts live stream.

3. **IOC Deep Analyzer**:
   - Deep intelligence lookup for IP Addresses, Domain Names, URLs, and File Hashes (SHA256/MD5).
   - Displays reputation tier, threat level, confidence percentage, geolocation, ASN registry, related threat actor campaigns, and recommended SOC mitigation actions.

4. **Threat Detection Engine & Log Explorer**:
   - Parses security logs and evaluates active detection rules:
     - **Brute Force Authentication** (`T1110`): Triggers on repeated failed login spikes.
     - **Obfuscated PowerShell** (`T1059.001`): Detects `-ExecutionPolicy Bypass`, `-enc`, and `DownloadString`.
     - **Network Port Scanning** (`T1046`): Identifies sequential SYN connection probes across internal subnets.
     - **Unusual Outbound C2** (`T1071.001`): Flags socket connections to blacklisted external C2 listeners.
   - Interactive log simulator for testing rule triggers in real time.

5. **Vulnerability Analysis Engine**:
   - Normalized Risk Score Calculator (0-100 index) combining CVSS 3.1 base score, asset criticality (1-10), network exposure tier (Public/Internal/Isolated), and exploitability vector.
   - Severity tiers: LOW (0-25), MEDIUM (26-50), HIGH (51-75), CRITICAL (76-100).

6. **MITRE ATT&CK Navigator**:
   - Interactive matrix grid mapping tactics (Reconnaissance to Impact) and techniques directly to active system alerts and detection event counts.

7. **Threat Correlation Engine**:
   - Correlates multi-stage sequential alerts targeting host assets into cohesive Incidents (e.g. Failed Login -> Valid Account Access -> PowerShell Payload -> C2 Beacon).
   - Renders interactive visual attack chronology graphs and incident status workflows (`New` -> `Investigating` -> `Contained` -> `Resolved` -> `Closed`).

8. **AI Threat Analysis Workbench**:
   - Neural reasoning engine outputting executive threat summaries, reconstructed attack scenarios, mapped TTPs, and actionable investigation/remediation steps.
   - **Critical Security Feature**: Explicitly distinguishes between **Confirmed Empirical Evidence** (verifiable log facts) and **AI Hypotheses** (unconfirmed adversary intent assumptions).

9. **Security Reports Generator**:
   - Executive Summary, Incident Breakdown, Malicious Threat Indicators (IOCs), and Remediation Roadmap with single-click **PDF Export** using jsPDF.

10. **Settings & Credential Vault**:
    - Complete transparency into server-side secret storage (VirusTotal, AbuseIPDB, AI API keys) ensuring zero credential leakage in client bundle code.

---

## Firestore Database Schema

The application is structured around the following Firestore collections:

- `users/{userId}`: `{ name, email, role, createdAt }`
- `alerts/{alertId}`: `{ title, severity, riskScore, sourceIP, destinationIP, mitreTechnique, status, assetName, detectedAt }`
- `incidents/{incidentId}`: `{ title, severity, riskScore, status, assignedAnalyst, affectedAsset, relatedAlertIds, mitreTechniques, timeline, remediation }`
- `logs/{logId}`: `{ timestamp, eventType, sourceIP, user, service, message, severity }`
- `iocs/{iocId}`: `{ value, type, reputation, threatLevel, confidence, relatedThreats, riskScore, country, asn, recommendedAction }`
- `vulnerabilities/{vulnId}`: `{ cveId, title, cvssScore, affectedAsset, service, exposure, exploitability, assetCriticality, calculatedRiskScore, riskLevel, status, remediation }`
- `assets/{assetId}`: `{ name, type, ipAddress, os, criticality, riskScore, status }`
- `mitreTechniques/{techId}`: `{ tactic, tacticId, techniques: [{ id, name, hits, severity }] }`
- `reports/{reportId}`: `{ title, type, content, createdBy, createdAt }`
- `auditLogs/{auditId}`: `{ action, actor, timestamp, details }`

---

## Technology Stack

- **Frontend**: React 18, Vite, Tailwind CSS, React Router v6, Lucide Icons, Recharts, jsPDF, html2canvas, Axios.
- **Firebase Platform**: Firebase Hosting, Firebase Authentication, Cloud Firestore, Cloud Functions.
- **Backend / Serverless**: Firebase Cloud Functions (Node 18 runtime).

---

## Local Development & Setup

### 1. Clone & Install Dependencies
```bash
# Clone the repository
git clone https://github.com/your-username/cybersentinel.git
cd cybersentinel

# Install root React dependencies
npm install

# Install Cloud Functions dependencies
cd functions && npm install && cd ..
```

### 2. Environment Configuration
Create a `.env` file in the project root based on `.env.example`:
```env
VITE_FIREBASE_API_KEY=your_firebase_api_key
VITE_FIREBASE_AUTH_DOMAIN=your_project.firebaseapp.com
VITE_FIREBASE_PROJECT_ID=your_project_id
VITE_FIREBASE_STORAGE_BUCKET=your_project.appspot.com
VITE_FIREBASE_MESSAGING_SENDER_ID=1234567890
VITE_FIREBASE_APP_ID=1:1234567890:web:abcdef123456
```
*(Note: If environment variables are omitted, CyberSentinel automatically runs in Fallback Mode with realistic mock SOC telemetry).*

### 3. Launch Local Development Server
```bash
npm run dev
```
Open `http://localhost:3000` in your web browser.

---

## Deployment Instructions

### 1. Build Production Bundle
```bash
npm run build
```

### 2. Deploy to Firebase
Ensure you have the Firebase CLI installed (`npm install -g firebase-tools`):
```bash
# Authenticate with Firebase
firebase login

# Initialize project configuration (if required)
firebase init

# Deploy Hosting and Cloud Functions
firebase deploy
```

---

## Security Model & Guidelines

- **Zero Client-Side Credential Exposure**: Sensitive external API credentials (VirusTotal, OpenAI, Gemini) are stored and executed exclusively on the server side using Firebase Cloud Functions or environment variables.
- **Granular Security Rules**: Firestore access control is enforced via strict rules based on user authentication status and role credentials (`request.auth != null`, `isAdmin()`, `isAnalyst()`).
- **Defensive Focus**: CyberSentinel is designed strictly for authorized security operations, lab environments, threat analysis, and educational research.
