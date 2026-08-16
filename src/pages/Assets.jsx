import React, { useState } from 'react';
import { Server, Search, Plus, ShieldCheck, AlertTriangle } from 'lucide-react';
import { INITIAL_MOCK_ASSETS } from '../services/mockData';
import RiskScoreGauge from '../components/common/RiskScoreGauge';

export const Assets = () => {
  const [assets, setAssets] = useState(INITIAL_MOCK_ASSETS);
  const [searchTerm, setSearchTerm] = useState('');

  const filteredAssets = assets.filter(a =>
    a.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
    a.ipAddress.includes(searchTerm) ||
    a.type.toLowerCase().includes(searchTerm.toLowerCase())
  );

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Server className="w-4 h-4 text-cyan-400" /> Infrastructure Inventory & Criticality Mapping
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Asset Management</h1>
          <p className="text-slate-400 text-xs mt-1">Directory of endpoints, domain controllers, cloud proxies, and servers.</p>
        </div>
      </div>

      {/* Asset Table */}
      <div className="cyber-card">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mb-4">
          <h3 className="text-sm font-semibold text-slate-200">Registered Enterprise Assets ({assets.length})</h3>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search Hostname or IP..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="cyber-input pl-8 py-1.5 text-xs w-64 font-mono"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 text-slate-400 uppercase font-mono text-[10px] border-b border-slate-800">
              <tr>
                <th className="py-2.5 px-3">Asset Hostname</th>
                <th className="py-2.5 px-3">Type / Category</th>
                <th className="py-2.5 px-3">IP Address</th>
                <th className="py-2.5 px-3">Operating System</th>
                <th className="py-2.5 px-3">Criticality</th>
                <th className="py-2.5 px-3">Risk Index</th>
                <th className="py-2.5 px-3">Health Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
              {filteredAssets.map((asset) => (
                <tr key={asset.id} className="hover:bg-slate-800/40 transition-colors">
                  <td className="py-3 px-3 font-bold text-slate-100">{asset.name}</td>
                  <td className="py-3 px-3 text-cyan-400">{asset.type}</td>
                  <td className="py-3 px-3 text-slate-300">{asset.ipAddress}</td>
                  <td className="py-3 px-3 text-slate-400 font-sans">{asset.os}</td>
                  <td className="py-3 px-3 text-slate-200">{asset.criticality}</td>
                  <td className="py-3 px-3 font-bold text-slate-100">{asset.riskScore}</td>
                  <td className="py-3 px-3">
                    <span className={`px-2 py-0.5 rounded text-[10px] ${
                      asset.status === 'Healthy' ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' :
                      asset.status === 'Compromised' ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30' : 'bg-amber-500/20 text-amber-300 border border-amber-500/30'
                    }`}>
                      {asset.status}
                    </span>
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

export default Assets;
