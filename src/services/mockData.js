// Comprehensive Mock Cybersecurity Dataset for CyberSentinel

export const INITIAL_MOCK_USERS = [
  {
    id: "user-admin-1",
    name: "Alex Vance (SecOps Lead)",
    email: "admin@sentinel.cyber",
    role: "admin",
    avatar: "https://images.unsplash.com/photo-1534528741775-53994a69daeb?w=150&auto=format&fit=crop&q=80"
  },
  {
    id: "user-analyst-1",
    name: "Sarah Chen (Senior Analyst)",
    email: "analyst@sentinel.cyber",
    role: "analyst",
    avatar: "https://images.unsplash.com/photo-1573496359142-b8d87734a5a2?w=150&auto=format&fit=crop&q=80"
  },
  {
    id: "user-viewer-1",
    name: "David Miller (Auditor)",
    email: "viewer@sentinel.cyber",
    role: "viewer",
    avatar: "https://images.unsplash.com/photo-1507003211169-0a1dd7228f2d?w=150&auto=format&fit=crop&q=80"
  }
];

export const INITIAL_MOCK_ALERTS = [
  {
    id: "ALT-2026-901",
    title: "Suspicious PowerShell Obfuscated Payload Execution",
    severity: "CRITICAL",
    riskScore: 94,
    sourceIP: "192.168.1.105",
    destinationIP: "45.142.214.88",
    mitreTechnique: "T1059.001",
    mitreName: "Command and Scripting Interpreter: PowerShell",
    status: "open",
    category: "Execution",
    assetName: "FINANCE-HOST-04",
    detectedAt: "2026-08-16T17:30:00Z",
    description: "PowerShell executed with encoded string payload containing DownloadString to unknown external IP.",
    payloadSnippet: "powershell.exe -e aW52b2tlLWV4cHJlc3Npb24gKGVudjA5OCk="
  },
  {
    id: "ALT-2026-902",
    title: "Domain Controller Multi-Account Brute Force Attack",
    severity: "HIGH",
    riskScore: 88,
    sourceIP: "192.168.1.20",
    destinationIP: "10.0.0.5",
    mitreTechnique: "T1110",
    mitreName: "Brute Force",
    status: "investigating",
    category: "Credential Access",
    assetName: "PRIMARY-DC-01",
    detectedAt: "2026-08-16T16:45:00Z",
    description: "Failed login count exceeded 35 attempts within 45 seconds targeting active domain accounts.",
    payloadSnippet: "Event ID 4625: SubStatus 0xc000006a (Bad Password)"
  },
  {
    id: "ALT-2026-903",
    title: "Internal Subnet Port Scanning Probe",
    severity: "MEDIUM",
    riskScore: 62,
    sourceIP: "10.0.4.55",
    destinationIP: "10.0.4.0/24",
    mitreTechnique: "T1046",
    mitreName: "Network Service Discovery",
    status: "open",
    category: "Discovery",
    assetName: "DEV-SUB-SRV",
    detectedAt: "2026-08-16T15:10:00Z",
    description: "Rapid SYN port scan targeting SMB (445), RDP (3389), and SSH (22) across internal IPs.",
    payloadSnippet: "Nmap/Masscan TCP SYN pattern on 1024 ports"
  },
  {
    id: "ALT-2026-904",
    title: "Unusual Outbound C2 Beaconing to High-Risk IP",
    severity: "CRITICAL",
    riskScore: 96,
    sourceIP: "192.168.1.105",
    destinationIP: "185.220.101.5",
    mitreTechnique: "T1071.001",
    mitreName: "Application Layer Protocol: Web Protocols",
    status: "investigating",
    category: "Command & Control",
    assetName: "FINANCE-HOST-04",
    detectedAt: "2026-08-16T14:20:00Z",
    description: "Periodic HTTP GET requests sent to known malicious Cobalt Strike listener endpoint.",
    payloadSnippet: "GET /api/v1/telemetry HTTP/1.1 User-Agent: CustomC2/1.0"
  },
  {
    id: "ALT-2026-905",
    title: "Privilege Escalation via SeDebugPrivilege Token",
    severity: "HIGH",
    riskScore: 82,
    sourceIP: "192.168.1.105",
    destinationIP: "127.0.0.1",
    mitreTechnique: "T1078",
    mitreName: "Valid Accounts",
    status: "contained",
    category: "Privilege Escalation",
    assetName: "FINANCE-HOST-04",
    detectedAt: "2026-08-16T12:05:00Z",
    description: "Standard domain account enabled debug privilege and injected thread into lsass.exe process.",
    payloadSnippet: "Process lsass.exe opened by pid 4412 with PROCESS_ALL_ACCESS"
  },
  {
    id: "ALT-2026-906",
    title: "Ransomware Volume Shadow Copy Deletion",
    severity: "CRITICAL",
    riskScore: 99,
    sourceIP: "192.168.1.18",
    destinationIP: "127.0.0.1",
    mitreTechnique: "T1490",
    mitreName: "Inhibit System Recovery",
    status: "open",
    category: "Impact",
    assetName: "FILE-SERVER-02",
    detectedAt: "2026-08-16T10:15:00Z",
    description: "vssadmin.exe delete shadows /all /quiet command executed by non-privileged user process.",
    payloadSnippet: "cmd.exe /c vssadmin delete shadows /all /quiet"
  }
];

export const INITIAL_MOCK_INCIDENTS = [
  {
    id: "INC-2026-01",
    title: "Possible Multi-Stage Account Compromise & Ransomware Staging",
    severity: "CRITICAL",
    riskScore: 94,
    status: "Investigating",
    assignedAnalyst: "Sarah Chen",
    createdAt: "2026-08-16T14:30:00Z",
    affectedAsset: "FINANCE-HOST-04",
    description: "Correlated chain starting from brute force authentication, progressing to PowerShell payload drop and C2 beaconing.",
    relatedAlertIds: ["ALT-2026-901", "ALT-2026-902", "ALT-2026-904", "ALT-2026-905"],
    mitreTechniques: ["T1110", "T1059.001", "T1078", "T1071.001"],
    relatedIOCs: ["45.142.214.88", "185.220.101.5", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
    timeline: [
      { time: "14:20:00", event: "Initial Brute Force detected on DC targeting user 'j.doe'", type: "alert" },
      { time: "14:22:15", event: "Successful logon registered on FINANCE-HOST-04 from 192.168.1.20", type: "log" },
      { time: "14:25:40", event: "Encoded PowerShell script launched via cmd prompt", type: "alert" },
      { time: "14:28:00", event: "Outbound C2 connection established to 185.220.101.5:8443", type: "alert" },
      { time: "14:30:00", event: "Automated Incident Correlation triggered by Threat Detection Engine", type: "system" }
    ],
    remediation: [
      "Isolate FINANCE-HOST-04 from corporate network via EDR endpoint isolation.",
      "Revoke active Kerberos ticket-granting tickets (TGT) for user 'j.doe'.",
      "Block IPs 45.142.214.88 and 185.220.101.5 at Palo Alto firewall border."
    ]
  },
  {
    id: "INC-2026-02",
    title: "Internal Reconnaissance & Network Discovery Surge",
    severity: "MEDIUM",
    riskScore: 65,
    status: "Contained",
    assignedAnalyst: "Alex Vance",
    createdAt: "2026-08-16T15:20:00Z",
    affectedAsset: "DEV-SUB-SRV",
    description: "Internal workstation scanning internal VLANs for unpatched SMB services.",
    relatedAlertIds: ["ALT-2026-903"],
    mitreTechniques: ["T1046"],
    relatedIOCs: ["10.0.4.55"],
    timeline: [
      { time: "15:10:00", event: "Port scan activity initiated targeting 10.0.4.0/24 subnet", type: "alert" },
      { time: "15:18:00", event: "Host network throttling rule auto-applied by SOC agent", type: "system" },
      { time: "15:20:00", event: "Analyst confirmed dev box running unauthorized vulnerability test script", type: "log" }
    ],
    remediation: [
      "Quarantine dev box 10.0.4.55 for security review.",
      "Update internal network segmentation security groups."
    ]
  }
];

export const INITIAL_MOCK_LOGS = [
  {
    id: "LOG-1001",
    timestamp: "2026-08-16T17:35:12Z",
    eventType: "AUTHENTICATION_FAILURE",
    sourceIP: "192.168.1.20",
    user: "admin_test",
    service: "SSHD",
    message: "Failed password for invalid user admin_test from 192.168.1.20 port 54221 ssh2",
    severity: "MEDIUM"
  },
  {
    id: "LOG-1002",
    timestamp: "2026-08-16T17:34:55Z",
    eventType: "POWERSHELL_EXECUTION",
    sourceIP: "192.168.1.105",
    user: "j.doe",
    service: "WinRM",
    message: "ScriptBlock logging: Powershell -ExecutionPolicy Bypass -File C:\\Users\\Public\\stage2.ps1",
    severity: "HIGH"
  },
  {
    id: "LOG-1003",
    timestamp: "2026-08-16T17:33:02Z",
    eventType: "OUTBOUND_FIREWALL_ALLOW",
    sourceIP: "192.168.1.105",
    user: "SYSTEM",
    service: "Firewall",
    message: "Outbound connection permitted 192.168.1.105:49152 -> 185.220.101.5:443 (Bytes: 4096)",
    severity: "CRITICAL"
  },
  {
    id: "LOG-1004",
    timestamp: "2026-08-16T17:30:10Z",
    eventType: "PORT_SCAN_SYN",
    sourceIP: "10.0.4.55",
    user: "unknown",
    service: "Kernel",
    message: "TCP SYN flooding detected from 10.0.4.55 targeting ports 1-1024",
    severity: "MEDIUM"
  },
  {
    id: "LOG-1005",
    timestamp: "2026-08-16T17:28:44Z",
    eventType: "PRIVILEGE_ESCALATION",
    sourceIP: "192.168.1.105",
    user: "j.doe",
    service: "Kernel",
    message: "Token Impersonation: Process subverted to NT AUTHORITY\\SYSTEM",
    severity: "HIGH"
  }
];

export const INITIAL_MOCK_IOCS = [
  {
    id: "ioc-1",
    value: "185.220.101.5",
    type: "IP Address",
    reputation: "Malicious",
    threatLevel: "CRITICAL",
    confidence: 98,
    relatedThreats: "Cobalt Strike C2, APT29",
    riskScore: 95,
    country: "RU",
    asn: "AS42459",
    recommendedAction: "Block immediately on perimeter firewalls and isolation at proxy level.",
    lastSeen: "2026-08-16T17:00:00Z"
  },
  {
    id: "ioc-2",
    value: "45.142.214.88",
    type: "IP Address",
    reputation: "Malicious",
    threatLevel: "HIGH",
    confidence: 92,
    relatedThreats: "QakBot Loader",
    riskScore: 89,
    country: "NL",
    asn: "AS206804",
    recommendedAction: "Drop all ingress/egress packets and check proxy cache for past connections.",
    lastSeen: "2026-08-16T16:30:00Z"
  },
  {
    id: "ioc-3",
    value: "update-windows-service.com",
    type: "Domain",
    reputation: "Suspicious",
    threatLevel: "HIGH",
    confidence: 85,
    relatedThreats: "Phishing Infrastructure",
    riskScore: 78,
    country: "DE",
    asn: "AS24940",
    recommendedAction: "Sinkhole domain on internal DNS resolvers.",
    lastSeen: "2026-08-16T14:15:00Z"
  },
  {
    id: "ioc-4",
    value: "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
    type: "File Hash (SHA256)",
    reputation: "Malicious",
    threatLevel: "CRITICAL",
    confidence: 99,
    relatedThreats: "LockBit 3.0 Ransomware",
    riskScore: 98,
    country: "N/A",
    asn: "N/A",
    recommendedAction: "Push hash rule to EDR agent to terminate execution on sight.",
    lastSeen: "2026-08-16T12:00:00Z"
  }
];

export const INITIAL_MOCK_VULNERABILITIES = [
  {
    id: "VULN-2026-001",
    cveId: "CVE-2024-38077",
    title: "Windows Remote Desktop Licensing Service RCE",
    cvssScore: 9.8,
    affectedAsset: "PRIMARY-DC-01",
    service: "RDP Licensing",
    exposure: "Internal Subnet",
    exploitability: "High (Public PoC Available)",
    assetCriticality: "Critical (10/10)",
    calculatedRiskScore: 96,
    riskLevel: "CRITICAL",
    status: "Unpatched",
    remediation: "Apply Microsoft KB5039211 immediately or disable RDP Licensing service if unused."
  },
  {
    id: "VULN-2026-002",
    cveId: "CVE-2024-21626",
    title: "runc Container Breakout / Leaky Vessels",
    cvssScore: 8.6,
    affectedAsset: "K8S-PROD-WORKER-02",
    service: "Docker / Containerd",
    exposure: "Internal Cluster",
    exploitability: "Medium",
    assetCriticality: "High (8/10)",
    calculatedRiskScore: 82,
    riskLevel: "HIGH",
    status: "In Progress",
    remediation: "Upgrade runc to v1.1.12 or higher across all Kubernetes node images."
  },
  {
    id: "VULN-2026-003",
    cveId: "CVE-2023-44487",
    title: "HTTP/2 Rapid Reset DDoS Vulnerability",
    cvssScore: 7.5,
    affectedAsset: "EDGE-PROXY-01",
    service: "Nginx Gateway",
    exposure: "Public Internet",
    exploitability: "High",
    assetCriticality: "High (8/10)",
    calculatedRiskScore: 74,
    riskLevel: "HIGH",
    status: "Patched",
    remediation: "Set keepalive_requests and limit_req directives in Nginx reverse proxy."
  },
  {
    id: "VULN-2026-004",
    cveId: "CVE-2023-38606",
    title: "Kernel Memory Arbitrary Read/Write via Operation Triangulation",
    cvssScore: 5.5,
    affectedAsset: "EXEC-MACBOOK-09",
    service: "macOS Kernel",
    exposure: "Local",
    exploitability: "Low",
    assetCriticality: "Medium (5/10)",
    calculatedRiskScore: 42,
    riskLevel: "MEDIUM",
    status: "Unpatched",
    remediation: "Enforce System Software Update 14.2 via MDM configuration profile."
  }
];

export const INITIAL_MOCK_ASSETS = [
  {
    id: "AST-101",
    name: "PRIMARY-DC-01",
    type: "Domain Controller",
    ipAddress: "10.0.0.5",
    os: "Windows Server 2022",
    criticality: "Critical",
    riskScore: 88,
    activeAlertsCount: 2,
    vulnerabilitiesCount: 1,
    status: "At Risk"
  },
  {
    id: "AST-102",
    name: "FINANCE-HOST-04",
    type: "Workstation",
    ipAddress: "192.168.1.105",
    os: "Windows 11 Enterprise",
    criticality: "High",
    riskScore: 94,
    activeAlertsCount: 4,
    vulnerabilitiesCount: 2,
    status: "Compromised"
  },
  {
    id: "AST-103",
    name: "EDGE-PROXY-01",
    type: "Web Gateway",
    ipAddress: "52.14.88.102",
    os: "Ubuntu 22.04 LTS",
    criticality: "High",
    riskScore: 35,
    activeAlertsCount: 0,
    vulnerabilitiesCount: 1,
    status: "Healthy"
  },
  {
    id: "AST-104",
    name: "FILE-SERVER-02",
    type: "NAS Server",
    ipAddress: "192.168.1.18",
    os: "Debian 12 Bookworm",
    criticality: "Medium",
    riskScore: 78,
    activeAlertsCount: 1,
    vulnerabilitiesCount: 0,
    status: "Warning"
  }
];

export const MITRE_ATTACK_MATRIX = [
  {
    tactic: "Reconnaissance",
    tacticId: "TA0043",
    techniques: [
      { id: "T1595", name: "Active Scanning", hits: 14, severity: "MEDIUM" },
      { id: "T1592", name: "Gather Victim Host Information", hits: 5, severity: "LOW" }
    ]
  },
  {
    tactic: "Initial Access",
    tacticId: "TA0001",
    techniques: [
      { id: "T1190", name: "Exploit Public-Facing Application", hits: 8, severity: "HIGH" },
      { id: "T1566", name: "Phishing", hits: 22, severity: "HIGH" }
    ]
  },
  {
    tactic: "Execution",
    tacticId: "TA0002",
    techniques: [
      { id: "T1059.001", name: "PowerShell", hits: 31, severity: "CRITICAL" },
      { id: "T1059.003", name: "Windows Command Shell", hits: 19, severity: "HIGH" }
    ]
  },
  {
    tactic: "Credential Access",
    tacticId: "TA0006",
    techniques: [
      { id: "T1110", name: "Brute Force", hits: 45, severity: "HIGH" },
      { id: "T1003", name: "OS Credential Dumping", hits: 12, severity: "CRITICAL" }
    ]
  },
  {
    tactic: "Discovery",
    tacticId: "TA0007",
    techniques: [
      { id: "T1046", name: "Network Service Discovery", hits: 28, severity: "MEDIUM" },
      { id: "T1082", name: "System Information Discovery", hits: 9, severity: "LOW" }
    ]
  },
  {
    tactic: "Command & Control",
    tacticId: "TA0011",
    techniques: [
      { id: "T1071.001", name: "Web Protocols (HTTP/HTTPS C2)", hits: 17, severity: "CRITICAL" },
      { id: "T1573", name: "Encrypted Channel", hits: 11, severity: "HIGH" }
    ]
  },
  {
    tactic: "Impact",
    tacticId: "TA0040",
    techniques: [
      { id: "T1490", name: "Inhibit System Recovery", hits: 4, severity: "CRITICAL" },
      { id: "T1486", name: "Data Encrypted for Impact", hits: 2, severity: "CRITICAL" }
    ]
  }
];
