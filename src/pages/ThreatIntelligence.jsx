import React, { useState } from 'react';
import { Globe, Search, ShieldAlert, Zap, Server, ExternalLink, Filter } from 'lucide-react';
import { INITIAL_MOCK_IOCS } from '../services/mockData';
import SeverityBadge from '../components/common/SeverityBadge';
import { useNavigate } from 'react-router-dom';

const THREAT_CAMPAIGN_PROFILES = [
  {
    name: "APT29 (Cozy Bear)",
    origin: "State-Sponsored (RU)",
    targetSectors: "Government, Defense, IT Infrastructure",
    activeExploits: "CVE-2024-38077, Phishing, OAuth Token Impersonation",
    mitreTechniques: ["T1566", "T1059.001", "T1078"],
    threatLevel: "CRITICAL",
    confidence: "98%"
  },
  {
    name: "LockBit 3.0 Ransomware Group",
    origin: "Cybercrime Syndicate",
    targetSectors: "Finance, Healthcare, Cloud Storage",
    activeExploits: "vssadmin shadow deletion, LSASS memory dump",
    mitreTechniques: ["T1490", "T1486", "T1003"],
    threatLevel: "CRITICAL",
    confidence: "95%"
  },
  {
    name: "QakBot / Pinkslipbot",
    origin: "Botnet Infrastructure",
    targetSectors: "Enterprise Networks, Retail, E-Commerce",
    activeExploits: "Malicious OneNote Attachments, DLL Sideloading",
    mitreTechniques: ["T1190", "T1071.001"],
    threatLevel: "HIGH",
    confidence: "90%"
  }
];

export const ThreatIntelligence = () => {
  const navigate = useNavigate();
  const [filterType, setFilterType] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');

  const filteredIOCs = INITIAL_MOCK_IOCS.filter(ioc => {
    const matchesFilter = filterType === 'ALL' || ioc.type.toUpperCase().includes(filterType);
    const matchesSearch = ioc.value.toLowerCase().includes(searchTerm.toLowerCase()) || 
                          ioc.relatedThreats.toLowerCase().includes(searchTerm.toLowerCase());
    return matchesFilter && matchesSearch;
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Globe className="w-4 h-4 text-cyan-400" /> Global Threat Radar & Intelligence Feed
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Threat Intelligence Registry</h1>
          <p className="text-slate-400 text-xs mt-1">Real-time threat actor profiles, IOC feeds, and adversary TTP correlation.</p>
        </div>
        <button 
          onClick={() => navigate('/ioc-analyzer')}
          className="cyber-btn-primary text-xs"
        >
          <Search className="w-4 h-4" /> Run Deep IOC Analysis
        </button>
      </div>

      {/* Active Threat Campaigns */}
      <div>
        <h2 className="text-sm font-semibold text-slate-200 mb-3 font-mono flex items-center gap-2">
          <Zap className="w-4 h-4 text-amber-400" /> Active Threat Actor Profiles & Campaigns
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {THREAT_CAMPAIGN_PROFILES.map((actor, idx) => (
            <div key={idx} className="cyber-card flex flex-col justify-between border-slate-800 hover:border-cyan-500/40">
              <div>
                <div className="flex justify-between items-start mb-2">
                  <h3 className="font-bold text-slate-100 text-sm font-sans">{actor.name}</h3>
                  <SeverityBadge severity={actor.threatLevel} />
                </div>
                <div className="text-[11px] font-mono text-cyan-400 mb-2">Origin: {actor.origin}</div>
                <div className="space-y-1 text-xs text-slate-300">
                  <p><span className="text-slate-500 font-mono text-[10px]">Targets:</span> {actor.targetSectors}</p>
                  <p><span className="text-slate-500 font-mono text-[10px]">Exploits:</span> {actor.activeExploits}</p>
                </div>
              </div>

              <div className="mt-4 pt-3 border-t border-slate-800/80 flex items-center justify-between">
                <div className="flex gap-1">
                  {actor.mitreTechniques.map(t => (
                    <span key={t} className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-mono text-[10px]">
                      {t}
                    </span>
                  ))}
                </div>
                <span className="text-[10px] font-mono text-emerald-400">{actor.confidence} Confidence</span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* IOC Registry Section */}
      <div className="cyber-card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-200">Indicator of Compromise (IOC) Database</h3>
            <p className="text-xs text-slate-400">Curated malicious IP addresses, domain names, hashes, and URLs</p>
          </div>

          <div className="flex items-center gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                placeholder="Filter IOC string..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="cyber-input pl-8 py-1 text-xs w-48 font-mono"
              />
            </div>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              className="cyber-input py-1 text-xs font-mono"
            >
              <option value="ALL">All Types</option>
              <option value="IP">IP Addresses</option>
              <option value="DOMAIN">Domains</option>
              <option value="HASH">Hashes</option>
            </select>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">IOC Value</th>
                <th className="py-2.5 px-3">Type</th>
                <th className="py-2.5 px-3">Reputation</th>
                <th className="py-2.5 px-3">Threat Level</th>
                <th className="py-2.5 px-3">Related Threats</th>
                <th className="py-2.5 px-3">Risk Score</th>
                <th className="py-2.5 px-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
              {filteredIOCs.map((ioc) => (
                <tr key={ioc.id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 px-3 text-cyan-300 font-bold max-w-xs truncate">{ioc.value}</td>
                  <td className="py-3 px-3 text-slate-400">{ioc.type}</td>
                  <td className="py-3 px-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] ${
                      ioc.reputation === 'Malicious' ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                    }`}>
                      {ioc.reputation}
                    </span>
                  </td>
                  <td className="py-3 px-3">
                    <SeverityBadge severity={ioc.threatLevel} />
                  </td>
                  <td className="py-3 px-3 text-slate-300 font-sans">{ioc.relatedThreats}</td>
                  <td className="py-3 px-3 font-bold text-slate-100">{ioc.riskScore}</td>
                  <td className="py-3 px-3 text-right">
                    <button 
                      onClick={() => navigate('/ioc-analyzer', { state: { ioc: ioc.value } })}
                      className="cyber-btn-secondary py-1 px-2.5 text-[10px] ml-auto"
                    >
                      Investigate <ExternalLink className="w-3 h-3" />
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

export default ThreatIntelligence;
