import React, { useState } from 'react';
import { AlertTriangle, Filter, Search, Sparkles, Flame, CheckCircle2, ShieldAlert } from 'lucide-react';
import { INITIAL_MOCK_ALERTS } from '../services/mockData';
import { correlateSecurityEvents } from '../services/correlationEngine';
import SeverityBadge from '../components/common/SeverityBadge';
import { useNavigate } from 'react-router-dom';

export const Alerts = () => {
  const navigate = useNavigate();
  const [alerts, setAlerts] = useState(INITIAL_MOCK_ALERTS);
  const [selectedAlertIds, setSelectedAlertIds] = useState([]);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');

  const toggleSelect = (id) => {
    if (selectedAlertIds.includes(id)) {
      setSelectedAlertIds(selectedAlertIds.filter(i => i !== id));
    } else {
      setSelectedAlertIds([...selectedAlertIds, id]);
    }
  };

  const handleCorrelateSelected = () => {
    const selectedAlerts = alerts.filter(a => selectedAlertIds.includes(a.id));
    if (selectedAlerts.length === 0) return;

    const newIncidents = correlateSecurityEvents(selectedAlerts);
    if (newIncidents && newIncidents.length > 0) {
      navigate('/incidents', { state: { createdIncident: newIncidents[0] } });
    }
  };

  const filteredAlerts = alerts.filter(a => {
    const matchesSev = severityFilter === 'ALL' || a.severity === severityFilter;
    const matchesSearch = a.title.toLowerCase().includes(searchTerm.toLowerCase()) ||
                          a.sourceIP.includes(searchTerm) ||
                          a.mitreTechnique.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesSev && matchesSearch;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <AlertTriangle className="w-4 h-4 text-cyan-400" /> Active Alert Monitoring & Threat Triage
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Security Alerts Center</h1>
          <p className="text-slate-400 text-xs mt-1">Review flagged security alerts, trigger correlation engines, and initiate AI diagnostics.</p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={handleCorrelateSelected}
            disabled={selectedAlertIds.length === 0}
            className="cyber-btn-primary font-mono text-xs"
          >
            <Flame className="w-4 h-4" /> Correlate Selected into Incident ({selectedAlertIds.length})
          </button>
        </div>
      </div>

      {/* Alerts Table */}
      <div className="cyber-card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
          <h3 className="text-sm font-semibold text-slate-200">Alert Triage Queue ({filteredAlerts.length})</h3>
          <div className="flex items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Search alerts or IP..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="cyber-input pl-8 py-1.5 text-xs w-56 font-mono"
              />
            </div>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="cyber-input py-1.5 text-xs font-mono"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">
                  <input
                    type="checkbox"
                    onChange={(e) => {
                      if (e.target.checked) setSelectedAlertIds(filteredAlerts.map(a => a.id));
                      else setSelectedAlertIds([]);
                    }}
                    checked={selectedAlertIds.length === filteredAlerts.length && filteredAlerts.length > 0}
                    className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
                  />
                </th>
                <th className="py-2.5 px-3">Alert Title</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">Risk Score</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">MITRE Technique</th>
                <th className="py-2.5 px-3">Asset</th>
                <th className="py-2.5 px-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
              {filteredAlerts.map((a) => (
                <tr key={a.id} className={`hover:bg-slate-800/40 transition-colors ${selectedAlertIds.includes(a.id) ? 'bg-cyan-950/30' : ''}`}>
                  <td className="py-3 px-3">
                    <input
                      type="checkbox"
                      checked={selectedAlertIds.includes(a.id)}
                      onChange={() => toggleSelect(a.id)}
                      className="rounded bg-slate-900 border-slate-700 text-cyan-500 focus:ring-0"
                    />
                  </td>
                  <td className="py-3 px-3">
                    <div className="font-bold text-slate-200 font-sans">{a.title}</div>
                    <div className="text-[10px] text-slate-400">{a.description}</div>
                  </td>
                  <td className="py-3 px-3">
                    <SeverityBadge severity={a.severity} />
                  </td>
                  <td className="py-3 px-3 font-bold text-slate-100">{a.riskScore}</td>
                  <td className="py-3 px-3 text-cyan-400">{a.sourceIP}</td>
                  <td className="py-3 px-3 text-slate-300">{a.mitreTechnique}</td>
                  <td className="py-3 px-3 text-slate-400 font-sans">{a.assetName}</td>
                  <td className="py-3 px-3 text-right">
                    <button
                      onClick={() => navigate('/ai-analysis', { state: { alert: a } })}
                      className="cyber-btn-secondary py-1 px-2.5 text-[10px] ml-auto flex items-center gap-1"
                    >
                      <Sparkles className="w-3 h-3 text-cyan-400" /> AI Analyze
                    </button>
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

export default Alerts;
