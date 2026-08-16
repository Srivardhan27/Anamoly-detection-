import React, { useState } from 'react';
import { Grid, Search, ExternalLink, ShieldAlert, CheckCircle2 } from 'lucide-react';
import { MITRE_ATTACK_MATRIX } from '../services/mockData';
import SeverityBadge from '../components/common/SeverityBadge';
import { useNavigate } from 'react-router-dom';

export const MitreAttack = () => {
  const navigate = useNavigate();
  const [selectedTech, setSelectedTech] = useState(MITRE_ATTACK_MATRIX[2].techniques[0]);
  const [searchTerm, setSearchTerm] = useState('');

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Grid className="w-4 h-4 text-cyan-400" /> Enterprise Adversary Tactics & Techniques Navigator
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">MITRE ATT&CK Matrix Mapping</h1>
          <p className="text-slate-400 text-xs mt-1">Visualize detected security events mapped directly to standard MITRE ATT&CK framework tactics.</p>
        </div>
      </div>

      {/* MITRE Matrix Grid */}
      <div className="cyber-card overflow-x-auto">
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3 min-w-[900px]">
          {MITRE_ATTACK_MATRIX.map((tactic) => (
            <div key={tactic.tacticId} className="space-y-2">
              <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 text-center">
                <span className="text-[10px] font-mono text-cyan-400 font-bold block">{tactic.tacticId}</span>
                <span className="text-xs font-bold text-slate-200 font-sans">{tactic.tactic}</span>
              </div>

              <div className="space-y-2">
                {tactic.techniques.map((tech) => (
                  <div
                    key={tech.id}
                    onClick={() => setSelectedTech(tech)}
                    className={`p-3 rounded-lg border cursor-pointer transition-all ${
                      selectedTech?.id === tech.id
                        ? 'border-cyan-400 bg-cyan-950/40 shadow-glow-cyan'
                        : 'border-slate-800 bg-slate-900/80 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between text-[10px] font-mono mb-1">
                      <span className="text-cyan-300 font-bold">{tech.id}</span>
                      <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-400 font-bold">
                        {tech.hits} Hits
                      </span>
                    </div>
                    <p className="text-[11px] font-sans font-semibold text-slate-200 line-clamp-2">{tech.name}</p>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Selected Technique Inspector */}
      {selectedTech && (
        <div className="cyber-card border-cyan-500/30">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
            <div>
              <div className="flex items-center gap-3 mb-1">
                <span className="text-lg font-mono font-bold text-cyan-400">{selectedTech.id}</span>
                <SeverityBadge severity={selectedTech.severity} />
                <span className="text-xs font-mono text-slate-400">Total System Detection Count: {selectedTech.hits}</span>
              </div>
              <h2 className="text-xl font-bold text-slate-100 font-sans">{selectedTech.name}</h2>
            </div>
            <button
              onClick={() => navigate('/alerts')}
              className="cyber-btn-secondary text-xs font-mono"
            >
              Search Triggered Alerts <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-4 text-xs font-mono">
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800">
              <h4 className="text-slate-400 uppercase text-[10px] mb-1">Detection Logic Summary</h4>
              <p className="text-slate-300 font-sans">
                Rule evaluates telemetry streams for process command line arguments matching known payload signatures for technique {selectedTech.id}.
              </p>
            </div>
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800">
              <h4 className="text-slate-400 uppercase text-[10px] mb-1">Standard Mitigation Policy</h4>
              <p className="text-slate-300 font-sans">
                Restrict process execution privileges, enforce script block logging, and deploy perimeter firewall restrictions.
              </p>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default MitreAttack;
