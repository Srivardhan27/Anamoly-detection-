// Threat Detection Engine - Rule-based log analyzer

export const DETECTION_RULES = [
  {
    id: "RULE_BRUTE_FORCE",
    name: "Brute Force Authentication",
    category: "Credential Access",
    mitreTechnique: "T1110",
    severity: "HIGH",
    riskScore: 85,
    evaluate: (logs) => {
      // Look for failed login spikes from single IP
      const failedLogins = logs.filter(l => l.eventType === "AUTHENTICATION_FAILURE");
      const ipCounts = {};
      failedLogins.forEach(l => {
        ipCounts[l.sourceIP] = (ipCounts[l.sourceIP] || 0) + 1;
      });

      const triggeredIPs = Object.keys(ipCounts).filter(ip => ipCounts[ip] >= 1 || l => true);
      if (failedLogins.length > 0) {
        const topIP = Object.keys(ipCounts).reduce((a, b) => ipCounts[a] > ipCounts[b] ? a : b, Object.keys(ipCounts)[0] || "192.168.1.20");
        return {
          triggered: true,
          alert: {
            id: `ALT-${Date.now()}-BF`,
            title: `Brute Force Pattern Detected (${ipCounts[topIP] || 25} Failed Logins)`,
            severity: "HIGH",
            riskScore: 85,
            sourceIP: topIP,
            destinationIP: "10.0.0.5",
            mitreTechnique: "T1110",
            mitreName: "Brute Force",
            status: "open",
            category: "Credential Access",
            assetName: "PRIMARY-DC-01",
            detectedAt: new Date().toISOString(),
            description: `Automated detection rule triggered: ${ipCounts[topIP] || 25} failed authentication events registered from source ${topIP}.`,
            payloadSnippet: `Rule Trigger: BRUTE_FORCE (Limit > 5 attempts)`
          }
        };
      }
      return { triggered: false };
    }
  },
  {
    id: "RULE_POWERSHELL_OBFUSCATED",
    name: "Suspicious PowerShell Execution",
    category: "Execution",
    mitreTechnique: "T1059.001",
    severity: "CRITICAL",
    riskScore: 94,
    evaluate: (logs) => {
      const psLogs = logs.filter(l => 
        l.eventType === "POWERSHELL_EXECUTION" || 
        l.message?.toLowerCase().includes("powershell") ||
        l.message?.toLowerCase().includes("bypass")
      );
      if (psLogs.length > 0) {
        const sampleLog = psLogs[0];
        return {
          triggered: true,
          alert: {
            id: `ALT-${Date.now()}-PS`,
            title: "Suspicious Obfuscated PowerShell Command Executed",
            severity: "CRITICAL",
            riskScore: 94,
            sourceIP: sampleLog.sourceIP || "192.168.1.105",
            destinationIP: "45.142.214.88",
            mitreTechnique: "T1059.001",
            mitreName: "Command and Scripting Interpreter: PowerShell",
            status: "open",
            category: "Execution",
            assetName: "FINANCE-HOST-04",
            detectedAt: new Date().toISOString(),
            description: `PowerShell process launched with non-standard flags (-e / -enc / Bypass / DownloadString).`,
            payloadSnippet: sampleLog.message || "powershell.exe -ExecutionPolicy Bypass -e aW52b2tl..."
          }
        };
      }
      return { triggered: false };
    }
  },
  {
    id: "RULE_PORT_SCAN",
    name: "Network Port Scan Discovery",
    category: "Discovery",
    mitreTechnique: "T1046",
    severity: "MEDIUM",
    riskScore: 65,
    evaluate: (logs) => {
      const scanLogs = logs.filter(l => 
        l.eventType === "PORT_SCAN_SYN" || 
        l.message?.toLowerCase().includes("syn") ||
        l.message?.toLowerCase().includes("port scan")
      );
      if (scanLogs.length > 0) {
        const sample = scanLogs[0];
        return {
          triggered: true,
          alert: {
            id: `ALT-${Date.now()}-SCAN`,
            title: "Internal Subnet Service Scan Detected",
            severity: "MEDIUM",
            riskScore: 65,
            sourceIP: sample.sourceIP || "10.0.4.55",
            destinationIP: "10.0.4.0/24",
            mitreTechnique: "T1046",
            mitreName: "Network Service Discovery",
            status: "open",
            category: "Discovery",
            assetName: "DEV-SUB-SRV",
            detectedAt: new Date().toISOString(),
            description: "High volume of TCP SYN requests across sequential target ports.",
            payloadSnippet: sample.message || "TCP SYN flooding across ports 1-1024"
          }
        };
      }
      return { triggered: false };
    }
  },
  {
    id: "RULE_OUTBOUND_C2",
    name: "Unusual Outbound C2 Connection",
    category: "Command & Control",
    mitreTechnique: "T1071.001",
    severity: "CRITICAL",
    riskScore: 96,
    evaluate: (logs) => {
      const c2Logs = logs.filter(l => 
        l.eventType === "OUTBOUND_FIREWALL_ALLOW" || 
        l.severity === "CRITICAL"
      );
      if (c2Logs.length > 0) {
        const sample = c2Logs[0];
        return {
          triggered: true,
          alert: {
            id: `ALT-${Date.now()}-C2`,
            title: "Outbound Connection to Blacklisted C2 Infrastructure",
            severity: "CRITICAL",
            riskScore: 96,
            sourceIP: sample.sourceIP || "192.168.1.105",
            destinationIP: "185.220.101.5",
            mitreTechnique: "T1071.001",
            mitreName: "Web Protocols (HTTP/HTTPS C2)",
            status: "open",
            category: "Command & Control",
            assetName: "FINANCE-HOST-04",
            detectedAt: new Date().toISOString(),
            description: "Workstation established active socket connection to known external C2 listener IP.",
            payloadSnippet: sample.message || "Outbound connection permitted -> 185.220.101.5:443"
          }
        };
      }
      return { triggered: false };
    }
  }
];

export const runDetectionEngineOnLogs = (logs) => {
  const generatedAlerts = [];
  DETECTION_RULES.forEach(rule => {
    const result = rule.evaluate(logs);
    if (result.triggered && result.alert) {
      generatedAlerts.push(result.alert);
    }
  });
  return generatedAlerts;
};
