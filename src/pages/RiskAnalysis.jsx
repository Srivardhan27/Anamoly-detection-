import React from 'react';
import { BarChart3, ShieldAlert, TrendingUp, AlertTriangle, CheckCircle2, Server } from 'lucide-react';
import RiskScoreGauge from '../components/common/RiskScoreGauge';
import { INITIAL_MOCK_ASSETS } from '../services/mockData';

export const RiskAnalysis = () => {
  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <BarChart3 className="w-4 h-4 text-cyan-400" /> Organizational Posture & Threat Vector Scoring
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Risk Analysis & Posture</h1>
          <p className="text-slate-400 text-xs mt-1">Holistic risk index, asset vulnerability density, and attack surface exposure.</p>
        </div>
      </div>

      {/* Main Risk Index Banner */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="cyber-card md:col-span-2 border-rose-500/40 bg-slate-900/90 shadow-glow-red flex items-center justify-between p-6">
          <div>
            <span className="text-xs font-mono text-rose-400 uppercase tracking-widest block mb-1">Current Organizational Threat Posture</span>
            <h2 className="text-3xl font-bold text-slate-100 font-mono">HIGH RISK TIER (88/100)</h2>
            <p className="text-xs text-slate-400 mt-2 max-w-md">
              High concentration of unpatched Remote Code Execution CVEs on Domain Controller combined with active Cobalt Strike C2 beaconing.
            </p>
          </div>
          <RiskScoreGauge score={88} size="lg" />
        </div>

        <div className="cyber-card flex flex-col justify-between p-6">
          <h3 className="text-xs font-mono text-slate-400 uppercase">Compliance Standard Alignment</h3>
          <div className="space-y-2 my-2 text-xs font-mono">
            <div className="flex justify-between">
              <span className="text-slate-300">NIST SP 800-53</span>
              <span className="text-amber-400 font-bold">78% Compliant</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-300">ISO/IEC 27001</span>
              <span className="text-emerald-400 font-bold">89% Compliant</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-300">SOC 2 Type II</span>
              <span className="text-emerald-400 font-bold">92% Compliant</span>
            </div>
          </div>
          <span className="text-[10px] font-mono text-slate-500">Automated Security Audit Benchmark</span>
        </div>
      </div>

      {/* Riskiest Infrastructure Assets */}
      <div className="cyber-card">
        <h3 className="text-sm font-semibold text-slate-200 mb-4 font-mono">Highest Risk Assets Ranking</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {INITIAL_MOCK_ASSETS.map((asset) => (
            <div key={asset.id} className="p-4 bg-slate-950 rounded-xl border border-slate-800 flex items-center justify-between text-xs font-mono">
              <div className="space-y-1">
                <div className="font-bold text-slate-100 font-sans text-sm flex items-center gap-2">
                  <Server className="w-4 h-4 text-cyan-400" /> {asset.name}
                </div>
                <div className="text-slate-400 text-[11px]">{asset.type} • IP: {asset.ipAddress}</div>
                <div className="text-slate-500 text-[10px]">{asset.os}</div>
              </div>
              <div className="text-right">
                <RiskScoreGauge score={asset.riskScore} size="sm" />
                <span className="text-[10px] font-mono text-rose-400 mt-1 block uppercase font-bold">{asset.status}</span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default RiskAnalysis;
