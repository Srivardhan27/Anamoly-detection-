import React, { useState } from 'react';
import { Terminal, Play, Plus, Search, AlertTriangle, ShieldCheck, RefreshCw, Sparkles } from 'lucide-react';
import { INITIAL_MOCK_LOGS } from '../services/mockData';
import { runDetectionEngineOnLogs, DETECTION_RULES } from '../services/detectionEngine';
import SeverityBadge from '../components/common/SeverityBadge';
import { useNavigate } from 'react-router-dom';

export const LogExplorer = () => {
  const navigate = useNavigate();
  const [logs, setLogs] = useState(INITIAL_MOCK_LOGS);
  const [filterType, setFilterType] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [generatedAlerts, setGeneratedAlerts] = useState([]);
  const [runningRules, setRunningRules] = useState(false);

  // Quick Log Ingestion Generator
  const handleInjectSampleLog = (type) => {
    let newLog = null;
    if (type === 'BRUTE_FORCE') {
      newLog = {
        id: `LOG-${Date.now()}`,
        timestamp: new Date().toISOString(),
        eventType: "AUTHENTICATION_FAILURE",
        sourceIP: "192.168.1.20",
        user: "root",
        service: "SSHD",
        message: "Failed password for root from 192.168.1.20 port 59124 (Attempt 28)",
        severity: "HIGH"
      };
    } else if (type === 'POWERSHELL') {
      newLog = {
        id: `LOG-${Date.now()}`,
        timestamp: new Date().toISOString(),
        eventType: "POWERSHELL_EXECUTION",
        sourceIP: "192.168.1.105",
        user: "j.doe",
        service: "WinRM",
        message: "powershell.exe -ExecutionPolicy Bypass -enc aW52b2tlLXZ1bG5lcmFiaWxpdHk=",
        severity: "CRITICAL"
      };
    } else {
      newLog = {
        id: `LOG-${Date.now()}`,
        timestamp: new Date().toISOString(),
        eventType: "PORT_SCAN_SYN",
        sourceIP: "10.0.4.55",
        user: "unknown",
        service: "Kernel",
        message: "SYN scan probe detected across sequential ports 1-1024",
        severity: "MEDIUM"
      };
    }

    setLogs([newLog, ...logs]);
  };

  const handleRunDetectionEngine = () => {
    setRunningRules(true);
    setTimeout(() => {
      const alerts = runDetectionEngineOnLogs(logs);
      setGeneratedAlerts(alerts);
      setRunningRules(false);
    }, 500);
  };

  const filteredLogs = logs.filter(l => {
    const matchesType = filterType === 'ALL' || l.eventType === filterType;
    const matchesSearch = l.message.toLowerCase().includes(searchTerm.toLowerCase()) || 
                          l.sourceIP.includes(searchTerm) ||
                          l.user.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesType && matchesSearch;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Terminal className="w-4 h-4 text-cyan-400" /> Security Event Stream & Rule Evaluation
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Security Log Explorer</h1>
          <p className="text-slate-400 text-xs mt-1">Real-time log ingestion, pattern matching, and automated threat rule triggers.</p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={handleRunDetectionEngine}
            disabled={runningRules}
            className="cyber-btn-primary font-mono text-xs uppercase tracking-wider font-bold"
          >
            <Play className="w-4 h-4" /> {runningRules ? "Evaluating Rules..." : "Execute Threat Rules"}
          </button>
        </div>
      </div>

      {/* Detection Rules Bar & Sample Ingestion Controls */}
      <div className="cyber-card flex flex-col md:flex-row md:items-center justify-between gap-4 border-cyan-500/30">
        <div>
          <h3 className="text-xs font-mono text-cyan-300 uppercase mb-1">Inject Simulated Telemetry Log Event:</h3>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => handleInjectSampleLog('BRUTE_FORCE')}
              className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 rounded text-xs font-mono flex items-center gap-1.5"
            >
              + Inject Brute Force Auth Failure
            </button>
            <button
              onClick={() => handleInjectSampleLog('POWERSHELL')}
              className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-rose-300 border border-slate-700 rounded text-xs font-mono flex items-center gap-1.5"
            >
              + Inject Obfuscated PowerShell
            </button>
            <button
              onClick={() => handleInjectSampleLog('SCAN')}
              className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 rounded text-xs font-mono flex items-center gap-1.5"
            >
              + Inject Port Scan Event
            </button>
          </div>
        </div>

        <div className="text-right text-xs font-mono text-slate-400">
          Active Rules Loaded: <span className="text-cyan-400 font-bold">{DETECTION_RULES.length} Rules</span>
        </div>
      </div>

      {/* Detection Engine Generated Alerts Alert Banner */}
      {generatedAlerts.length > 0 && (
        <div className="bg-rose-950/40 border border-rose-500/40 rounded-2xl p-5 shadow-glow-red space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-rose-400 flex items-center gap-2 font-mono">
              <AlertTriangle className="w-5 h-5 animate-pulse" /> Threat Detection Engine Triggered ({generatedAlerts.length} New Alerts)
            </h3>
            <button
              onClick={() => navigate('/alerts')}
              className="cyber-btn-secondary py-1 text-xs"
            >
              View in Alerts Center
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {generatedAlerts.map(a => (
              <div key={a.id} className="p-3 bg-slate-900/90 border border-rose-500/30 rounded-lg text-xs font-mono flex items-center justify-between">
                <div>
                  <div className="font-bold text-slate-200">{a.title}</div>
                  <div className="text-[10px] text-slate-400">{a.mitreTechnique} • Risk Score: {a.riskScore}</div>
                </div>
                <SeverityBadge severity={a.severity} />
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Security Logs Table */}
      <div className="cyber-card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
          <h3 className="text-sm font-semibold text-slate-200">Raw Security Event Log Stream</h3>
          <div className="flex items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search log string or IP..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="cyber-input pl-8 py-1.5 text-xs w-64 font-mono"
              />
            </div>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              className="cyber-input py-1.5 text-xs font-mono"
            >
              <option value="ALL">All Event Types</option>
              <option value="AUTHENTICATION_FAILURE">Auth Failure</option>
              <option value="POWERSHELL_EXECUTION">PowerShell</option>
              <option value="OUTBOUND_FIREWALL_ALLOW">Outbound FW</option>
              <option value="PORT_SCAN_SYN">SYN Scan</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">Timestamp</th>
                <th className="py-2.5 px-3">Event Type</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">User Context</th>
                <th className="py-2.5 px-3">Raw Log Message</th>
                <th className="py-2.5 px-3">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
              {filteredLogs.map((log) => (
                <tr key={log.id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 px-3 text-slate-400 text-[10px]">{new Date(log.timestamp).toLocaleTimeString()}</td>
                  <td className="py-3 px-3 font-bold text-cyan-400">{log.eventType}</td>
                  <td className="py-3 px-3 text-slate-300">{log.sourceIP}</td>
                  <td className="py-3 px-3 text-slate-400">{log.user}</td>
                  <td className="py-3 px-3 text-slate-200 max-w-md truncate">{log.message}</td>
                  <td className="py-3 px-3">
                    <SeverityBadge severity={log.severity} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

export default LogExplorer;
