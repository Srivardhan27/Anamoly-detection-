/**
 * Threat Correlation Engine
 * Correlates multiple security events and alerts into unified incidents with attack graphs.
 */

export const correlateSecurityEvents = (alerts, logs = []) => {
  if (!alerts || alerts.length === 0) return null;

  // Group alerts by source IP or Asset Name
  const groups = {};
  alerts.forEach(alert => {
    const key = alert.assetName || alert.sourceIP || "GLOBAL";
    if (!groups[key]) groups[key] = [];
    groups[key].push(alert);
  });

  const generatedIncidents = [];

  Object.keys(groups).forEach((key, idx) => {
    const groupAlerts = groups[key];
    const maxRisk = Math.max(...groupAlerts.map(a => a.riskScore || 50));
    
    // Sort timeline chronologically
    const sortedAlerts = [...groupAlerts].sort((a, b) => new Date(a.detectedAt || 0) - new Date(b.detectedAt || 0));
    
    const mitreTechs = Array.from(new Set(sortedAlerts.map(a => a.mitreTechnique).filter(Boolean)));
    const iocList = Array.from(new Set(sortedAlerts.map(a => a.destinationIP || a.sourceIP).filter(Boolean)));

    const incident = {
      id: `INC-2026-${100 + idx}`,
      title: `Correlated Security Incident: ${sortedAlerts[0]?.title || 'Multi-Vector Activity'}`,
      severity: maxRisk >= 90 ? "CRITICAL" : maxRisk >= 70 ? "HIGH" : "MEDIUM",
      riskScore: Math.min(99, maxRisk + (sortedAlerts.length > 2 ? 5 : 0)),
      status: "New",
      assignedAnalyst: "Unassigned",
      createdAt: new Date().toISOString(),
      affectedAsset: key,
      description: `Automated Threat Correlation Engine grouped ${sortedAlerts.length} related alerts targeting ${key}. Attack chain spans techniques: ${mitreTechs.join(', ')}.`,
      relatedAlertIds: sortedAlerts.map(a => a.id),
      mitreTechniques: mitreTechs,
      relatedIOCs: iocList,
      timeline: sortedAlerts.map(a => ({
        time: new Date(a.detectedAt || Date.now()).toLocaleTimeString(),
        event: `${a.title} (${a.mitreTechnique})`,
        type: "alert"
      })),
      remediation: [
        `Isolate target asset ${key} from internal network immediately.`,
        `Apply EDR quarantine policy on involved executable payloads.`,
        `Revoke authentication tokens for associated user accounts.`
      ]
    };

    generatedIncidents.push(incident);
  });

  return generatedIncidents;
};
