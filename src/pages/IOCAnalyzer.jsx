import React, { useState, useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import { Search, ShieldAlert, Globe, ShieldCheck, Database, FileText, CheckCircle2, ArrowRight, Activity, Terminal } from 'lucide-react';
import SeverityBadge from '../components/common/SeverityBadge';
import RiskScoreGauge from '../components/common/RiskScoreGauge';
import { INITIAL_MOCK_IOCS, INITIAL_MOCK_LOGS } from '../services/mockData';

export const IOCAnalyzer = () => {
  const location = useLocation();
  const initialValue = location.state?.ioc || '185.220.101.5';
  const [query, setQuery] = useState(initialValue);
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState(null);

  const determineType = (val) => {
    if (/^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(val)) return 'IP Address';
    if (val.length === 64 || val.length === 40 || val.length === 32) return 'File Hash (SHA256/MD5)';
    if (val.includes('http://') || val.includes('https://')) return 'URL';
    if (val.includes('.')) return 'Domain Name';
    return 'IP Address / String';
  };

  const handleAnalyze = (e) => {
    if (e) e.preventDefault();
    if (!query.trim()) return;

    setAnalyzing(true);
    setTimeout(() => {
      const type = determineType(query);
      const matched = INITIAL_MOCK_IOCS.find(i => i.value.toLowerCase() === query.toLowerCase());

      const res = matched || {
        id: `ioc-${Date.now()}`,
        value: query,
        type: type,
        reputation: query.includes('192') || query.includes('10.') ? 'Clean / Internal' : 'Malicious',
        threatLevel: query.includes('192') ? 'LOW' : 'CRITICAL',
        confidence: 94,
        relatedThreats: 'Cobalt Strike C2, Automated Scanner Probe',
        riskScore: query.includes('192') ? 15 : 92,
        country: 'US',
        asn: 'AS13335 Cloudflare Inc',
        recommendedAction: 'Enforce perimeter block rule, inspect local DNS query caches, isolate endpoints establishing persistent TCP sockets.',
        lastSeen: new Date().toISOString()
      };

      setResult(res);
      setAnalyzing(false);
    }, 600);
  };

  useEffect(() => {
    if (initialValue) {
      handleAnalyze();
    }
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Search className="w-4 h-4 text-cyan-400" /> Server-Side Threat Intelligence Workbench
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">IOC Deep Analyzer</h1>
          <p className="text-slate-400 text-xs mt-1">Investigate suspicious IP addresses, domains, URLs, and file hashes securely.</p>
        </div>
      </div>

      {/* Input Search Form */}
      <div className="cyber-card">
        <form onSubmit={handleAnalyze} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Enter IP (e.g. 185.220.101.5), Domain, URL, or SHA256 Hash..."
              className="w-full cyber-input pl-10 py-2.5 font-mono text-xs"
            />
          </div>
          <button
            type="submit"
            disabled={analyzing}
            className="cyber-btn-primary font-mono text-xs py-2.5 px-6 uppercase tracking-wider font-bold"
          >
            {analyzing ? "Scanning Intelligence..." : "Run Analysis"}
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>
      </div>

      {/* Results Workbench */}
      {result && (
        <div className="space-y-6">
          {/* Main Summary Row */}
          <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
            <div className="cyber-card lg:col-span-3 flex flex-col justify-between">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                  <div>
                    <span className="text-[10px] font-mono text-slate-400 uppercase tracking-widest">{result.type}</span>
                    <h2 className="text-xl font-bold text-cyan-300 font-mono break-all">{result.value}</h2>
                  </div>
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={result.threatLevel} />
                    <span className={`px-2.5 py-1 rounded text-xs font-mono font-bold ${
                      result.reputation === 'Malicious' ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40' : 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/40'
                    }`}>
                      {result.reputation}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 py-3 border-y border-slate-800 text-xs font-mono">
                  <div>
                    <span className="text-slate-500 text-[10px] block">Confidence Level</span>
                    <span className="text-slate-200 font-bold">{result.confidence}% Verified</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">Country / Geo</span>
                    <span className="text-slate-200 font-bold">{result.country || 'Global'}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">ASN Registry</span>
                    <span className="text-slate-200 font-bold truncate block">{result.asn || 'N/A'}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 text-[10px] block">Last Sighting</span>
                    <span className="text-slate-200 font-bold">{new Date(result.lastSeen).toLocaleDateString()}</span>
                  </div>
                </div>

                <div className="mt-4">
                  <h4 className="text-xs font-mono text-slate-400 uppercase mb-1">Related Threat Actors & Malware Families</h4>
                  <p className="text-xs text-slate-200 font-medium">{result.relatedThreats}</p>
                </div>
              </div>
            </div>

            {/* Risk Gauge Card */}
            <div className="cyber-card flex flex-col items-center justify-center text-center border-slate-800">
              <span className="text-xs font-mono text-slate-400 uppercase mb-2">IOC Risk Index</span>
              <RiskScoreGauge score={result.riskScore} size="lg" />
              <div className="mt-3 text-xs font-mono font-bold text-rose-400 uppercase">
                {result.riskScore >= 76 ? 'HIGH THREAT IOC' : 'MEDIUM THREAT'}
              </div>
            </div>
          </div>

          {/* Actionable Guidance & Related Logs */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Mitigation Action */}
            <div className="cyber-card border-cyan-500/30 bg-slate-900/90">
              <h3 className="text-sm font-semibold text-cyan-300 flex items-center gap-2 mb-3">
                <CheckCircle2 className="w-4 h-4 text-cyan-400" /> Recommended SOC Mitigation Action
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed font-sans bg-slate-950 p-4 rounded-xl border border-slate-800">
                {result.recommendedAction}
              </p>
            </div>

            {/* Related Internal Security Event Logs */}
            <div className="cyber-card">
              <h3 className="text-sm font-semibold text-slate-200 flex items-center gap-2 mb-3">
                <Terminal className="w-4 h-4 text-cyan-400" /> Correlated Internal Logs ({INITIAL_MOCK_LOGS.length})
              </h3>
              <div className="space-y-2">
                {INITIAL_MOCK_LOGS.slice(0, 3).map(log => (
                  <div key={log.id} className="p-2.5 bg-slate-950/70 border border-slate-800 rounded-lg text-xs font-mono">
                    <div className="flex justify-between text-[10px] text-slate-400 mb-1">
                      <span>{log.eventType}</span>
                      <span>{log.timestamp}</span>
                    </div>
                    <p className="text-slate-300 text-[11px] truncate">{log.message}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default IOCAnalyzer;
