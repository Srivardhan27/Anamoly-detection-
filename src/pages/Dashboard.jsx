import React, { useState } from 'react';
import { 
  AlertTriangle, 
  Flame, 
  ShieldAlert, 
  Bug, 
  Search, 
  TrendingUp, 
  Activity, 
  CheckCircle2, 
  Sparkles, 
  ArrowUpRight,
  RefreshCw,
  SlidersHorizontal
} from 'lucide-react';
import { AreaChart, Area, XAxis, YAxis, Tooltip, ResponsiveContainer, PieChart, Pie, Cell, BarChart, Bar } from 'recharts';
import { INITIAL_MOCK_ALERTS, INITIAL_MOCK_INCIDENTS, INITIAL_MOCK_VULNERABILITIES, INITIAL_MOCK_IOCS } from '../services/mockData';
import SeverityBadge from '../components/common/SeverityBadge';
import RiskScoreGauge from '../components/common/RiskScoreGauge';
import { useNavigate, useOutletContext } from 'react-router-dom';

const THREAT_TREND_DATA = [
  { time: '00:00', alerts: 12, critical: 2 },
  { time: '04:00', alerts: 8, critical: 1 },
  { time: '08:00', alerts: 24, critical: 4 },
  { time: '12:00', alerts: 42, critical: 9 },
  { time: '16:00', alerts: 38, critical: 7 },
  { time: '20:00', alerts: 29, critical: 5 },
  { time: '24:00', alerts: 18, critical: 3 },
];

const SEVERITY_PIE_DATA = [
  { name: 'Critical', value: 4, color: '#f43f5e' },
  { name: 'High', value: 6, color: '#f59e0b' },
  { name: 'Medium', value: 8, color: '#eab308' },
  { name: 'Low', value: 12, color: '#10b981' },
];

const TOP_MITRE_DATA = [
  { technique: 'T1110 (Brute Force)', count: 45 },
  { technique: 'T1059.001 (PowerShell)', count: 31 },
  { technique: 'T1046 (Scan)', count: 28 },
  { technique: 'T1566 (Phishing)', count: 22 },
  { technique: 'T1071.001 (C2)', count: 17 },
];

export const Dashboard = () => {
  const navigate = useNavigate();
  const { searchQuery } = useOutletContext() || {};
  const [alerts, setAlerts] = useState(INITIAL_MOCK_ALERTS);

  const filteredAlerts = alerts.filter(a => 
    !searchQuery || 
    a.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
    a.sourceIP.includes(searchQuery) ||
    a.mitreTechnique.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const totalAlerts = alerts.length;
  const criticalAlerts = alerts.filter(a => a.severity === 'CRITICAL').length;
  const highRiskAlerts = alerts.filter(a => a.severity === 'HIGH').length;
  const activeIncidents = INITIAL_MOCK_INCIDENTS.length;
  const vulnerabilityCount = INITIAL_MOCK_VULNERABILITIES.length;
  const suspiciousIOCs = INITIAL_MOCK_IOCS.length;
  const systemRiskScore = 88;

  return (
    <div className="space-y-6">
      {/* Top Banner Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Activity className="w-4 h-4 animate-pulse" /> Real-time Security Operations Center
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">SOC Executive Defense Dashboard</h1>
          <p className="text-slate-400 text-xs mt-1">Continuous threat monitoring, automated anomaly detection, and MITRE ATT&CK mapping.</p>
        </div>
        <div className="flex items-center gap-3">
          <button 
            onClick={() => setAlerts([...INITIAL_MOCK_ALERTS])} 
            className="cyber-btn-secondary text-xs"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh Telemetry
          </button>
          <button 
            onClick={() => navigate('/ai-analysis')} 
            className="cyber-btn-primary text-xs"
          >
            <Sparkles className="w-3.5 h-3.5" /> Launch AI Investigation
          </button>
        </div>
      </div>

      {/* Metric Cards Row */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-7 gap-4">
        <div className="cyber-card flex flex-col justify-between">
          <div className="flex justify-between items-start text-slate-400 text-xs font-mono">
            <span>Total Alerts</span>
            <AlertTriangle className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-slate-100">{totalAlerts}</div>
            <div className="text-[10px] text-cyan-400 font-mono mt-1">+12% vs last 24h</div>
          </div>
        </div>

        <div className="cyber-card flex flex-col justify-between border-rose-500/30 bg-rose-950/10">
          <div className="flex justify-between items-start text-rose-400 text-xs font-mono">
            <span>Critical Alerts</span>
            <ShieldAlert className="w-4 h-4 text-rose-500 animate-pulse" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-rose-400">{criticalAlerts}</div>
            <div className="text-[10px] text-rose-400 font-mono mt-1">Requires immediate isolation</div>
          </div>
        </div>

        <div className="cyber-card flex flex-col justify-between border-amber-500/30">
          <div className="flex justify-between items-start text-amber-400 text-xs font-mono">
            <span>High Alerts</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-amber-400">{highRiskAlerts}</div>
            <div className="text-[10px] text-amber-400 font-mono mt-1">Under active triage</div>
          </div>
        </div>

        <div className="cyber-card flex flex-col justify-between">
          <div className="flex justify-between items-start text-slate-400 text-xs font-mono">
            <span>Active Incidents</span>
            <Flame className="w-4 h-4 text-orange-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-slate-100">{activeIncidents}</div>
            <div className="text-[10px] text-orange-400 font-mono mt-1">Correlated Chains</div>
          </div>
        </div>

        <div className="cyber-card flex flex-col justify-between">
          <div className="flex justify-between items-start text-slate-400 text-xs font-mono">
            <span>CVE Vulns</span>
            <Bug className="w-4 h-4 text-yellow-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-slate-100">{vulnerabilityCount}</div>
            <div className="text-[10px] text-yellow-400 font-mono mt-1">CVE-2024-38077 High</div>
          </div>
        </div>

        <div className="cyber-card flex flex-col justify-between">
          <div className="flex justify-between items-start text-slate-400 text-xs font-mono">
            <span>Active IOCs</span>
            <Search className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-3">
            <div className="text-2xl font-bold font-mono text-slate-100">{suspiciousIOCs}</div>
            <div className="text-[10px] text-cyan-400 font-mono mt-1">Flagged IPs/Domains</div>
          </div>
        </div>

        {/* Global Posture Gauge Card */}
        <div className="cyber-card flex flex-col items-center justify-center p-3 text-center border-rose-500/40 bg-slate-900/90 shadow-glow-red">
          <div className="text-[10px] font-mono text-slate-400 uppercase mb-1">Global Threat Index</div>
          <RiskScoreGauge score={systemRiskScore} size="md" />
          <span className="text-[10px] font-mono text-rose-400 mt-1 uppercase font-bold tracking-wider">HIGH THREAT LEVEL</span>
        </div>
      </div>

      {/* Analytics Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threat Trend Area Chart */}
        <div className="cyber-card lg:col-span-2 flex flex-col">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-cyan-400" /> 24-Hour Threat Velocity Trends
              </h3>
              <p className="text-xs text-slate-400">Total detected alerts vs. critical severity events</p>
            </div>
            <span className="text-[11px] font-mono text-cyan-400 bg-cyan-950 px-2 py-0.5 rounded border border-cyan-800">
              Live Stream
            </span>
          </div>

          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={THREAT_TREND_DATA}>
                <defs>
                  <linearGradient id="alertGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#00f0ff" stopOpacity={0.4}/>
                    <stop offset="95%" stopColor="#00f0ff" stopOpacity={0}/>
                  </linearGradient>
                  <linearGradient id="critGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ff2a6d" stopOpacity={0.5}/>
                    <stop offset="95%" stopColor="#ff2a6d" stopOpacity={0}/>
                  </linearGradient>
                </defs>
                <XAxis dataKey="time" stroke="#64748b" fontSize={11} tickLine={false} />
                <YAxis stroke="#64748b" fontSize={11} tickLine={false} />
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '12px' }}
                />
                <Area type="monotone" dataKey="alerts" stroke="#00f0ff" fillOpacity={1} fill="url(#alertGrad)" name="Total Alerts" />
                <Area type="monotone" dataKey="critical" stroke="#ff2a6d" fillOpacity={1} fill="url(#critGrad)" name="Critical Severity" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Severity Distribution Donut */}
        <div className="cyber-card flex flex-col justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-200 mb-1">Alert Severity Distribution</h3>
            <p className="text-xs text-slate-400 mb-4">Breakdown of current unhandled security events</p>
          </div>

          <div className="h-48 w-full relative flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={SEVERITY_PIE_DATA}
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={75}
                  paddingAngle={4}
                  dataKey="value"
                >
                  {SEVERITY_PIE_DATA.map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip 
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '12px' }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute text-center">
              <span className="text-xl font-bold font-mono text-slate-100">{totalAlerts}</span>
              <span className="block text-[10px] text-slate-400 font-mono">TOTAL</span>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 mt-4 pt-4 border-t border-slate-800 text-xs">
            {SEVERITY_PIE_DATA.map((s) => (
              <div key={s.name} className="flex items-center justify-between text-slate-300 font-mono">
                <span className="flex items-center gap-1.5">
                  <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: s.color }}></span>
                  {s.name}
                </span>
                <span className="font-bold">{s.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Bottom Section: MITRE Bar chart + Live Alert Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Top MITRE Techniques */}
        <div className="cyber-card">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold text-slate-200">Top MITRE ATT&CK Techniques</h3>
            <button onClick={() => navigate('/mitre-attack')} className="text-xs text-cyan-400 hover:underline font-mono flex items-center gap-1">
              View Matrix <ArrowUpRight className="w-3 h-3" />
            </button>
          </div>
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={TOP_MITRE_DATA} layout="vertical">
                <XAxis type="number" stroke="#64748b" fontSize={11} hide />
                <YAxis dataKey="technique" type="category" stroke="#94a3b8" fontSize={11} tickLine={false} width={130} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', borderRadius: '8px', fontSize: '12px' }} />
                <Bar dataKey="count" fill="#00f0ff" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Live Security Alerts Stream */}
        <div className="cyber-card lg:col-span-2 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-400" /> Active Security Alerts Feed
                </h3>
                <p className="text-xs text-slate-400">Real-time alert stream requiring analyst verification</p>
              </div>
              <button onClick={() => navigate('/alerts')} className="text-xs text-cyan-400 hover:underline font-mono">
                View All Alerts ({alerts.length})
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/90 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3">Alert Title</th>
                    <th className="py-2.5 px-3">Severity</th>
                    <th className="py-2.5 px-3">Source IP</th>
                    <th className="py-2.5 px-3">MITRE ID</th>
                    <th className="py-2.5 px-3">Risk Score</th>
                    <th className="py-2.5 px-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                  {filteredAlerts.slice(0, 5).map((a) => (
                    <tr key={a.id} className="hover:bg-slate-800/40 transition-colors">
                      <td className="py-3 px-3">
                        <div className="font-semibold text-slate-200 font-sans">{a.title}</div>
                        <div className="text-[10px] text-slate-400">{a.assetName} • {a.category}</div>
                      </td>
                      <td className="py-3 px-3">
                        <SeverityBadge severity={a.severity} />
                      </td>
                      <td className="py-3 px-3 text-cyan-400 font-mono">{a.sourceIP}</td>
                      <td className="py-3 px-3 text-slate-300">{a.mitreTechnique}</td>
                      <td className="py-3 px-3 font-bold text-slate-200">{a.riskScore}</td>
                      <td className="py-3 px-3 text-right">
                        <button 
                          onClick={() => navigate('/ai-analysis', { state: { alert: a } })}
                          className="px-2 py-1 bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 rounded text-[10px] transition-all flex items-center gap-1 ml-auto"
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
      </div>
    </div>
  );
};

export default Dashboard;
