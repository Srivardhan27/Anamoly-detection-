import React, { useState, useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import { Flame, Clock, User, ShieldAlert, CheckCircle2, ChevronRight, MessageSquare, Plus, Sparkles } from 'lucide-react';
import { INITIAL_MOCK_INCIDENTS } from '../services/mockData';
import SeverityBadge from '../components/common/SeverityBadge';
import RiskScoreGauge from '../components/common/RiskScoreGauge';
import { useNavigate } from 'react-router-dom';

export const Incidents = () => {
  const location = useLocation();
  const navigate = useNavigate();
  const [incidents, setIncidents] = useState(INITIAL_MOCK_INCIDENTS);
  const [selectedIncident, setSelectedIncident] = useState(INITIAL_MOCK_INCIDENTS[0]);
  const [newNote, setNewNote] = useState('');

  useEffect(() => {
    if (location.state?.createdIncident) {
      const created = location.state.createdIncident;
      setIncidents([created, ...incidents]);
      setSelectedIncident(created);
    }
  }, [location.state]);

  const handleStatusChange = (id, newStatus) => {
    const updated = incidents.map(inc => inc.id === id ? { ...inc, status: newStatus } : inc);
    setIncidents(updated);
    if (selectedIncident.id === id) {
      setSelectedIncident({ ...selectedIncident, status: newStatus });
    }
  };

  const handleAddNote = (e) => {
    e.preventDefault();
    if (!newNote.trim()) return;

    const newTimelineItem = {
      time: new Date().toLocaleTimeString(),
      event: `Analyst Note: ${newNote}`,
      type: 'analyst'
    };

    const updatedInc = {
      ...selectedIncident,
      timeline: [...selectedIncident.timeline, newTimelineItem]
    };

    setSelectedIncident(updatedInc);
    setIncidents(incidents.map(i => i.id === updatedInc.id ? updatedInc : i));
    setNewNote('');
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Flame className="w-4 h-4 text-orange-400" /> Correlated Threat Incident Management
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">Incident Response Workbench</h1>
          <p className="text-slate-400 text-xs mt-1">Multi-stage attack timeline investigation, analyst notes, and status workflows.</p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Incident List Column */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono text-slate-400 uppercase tracking-widest px-1">Active Incident Queue ({incidents.length})</h3>
          {incidents.map((inc) => (
            <div
              key={inc.id}
              onClick={() => setSelectedIncident(inc)}
              className={`cyber-card cursor-pointer transition-all ${
                selectedIncident.id === inc.id
                  ? 'border-cyan-500/60 bg-slate-900 shadow-glow-cyan'
                  : 'border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono font-bold text-cyan-400">{inc.id}</span>
                <SeverityBadge severity={inc.severity} />
              </div>
              <h4 className="font-bold text-slate-200 text-xs mb-2 font-sans line-clamp-2">{inc.title}</h4>
              <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-2 border-t border-slate-800/60">
                <span>Status: <strong className="text-slate-200">{inc.status}</strong></span>
                <span>Analyst: <strong className="text-slate-200">{inc.assignedAnalyst}</strong></span>
              </div>
            </div>
          ))}
        </div>

        {/* Detailed Incident View Column */}
        <div className="lg:col-span-2 space-y-6">
          {selectedIncident && (
            <div className="cyber-card space-y-6">
              {/* Header Info */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
                <div>
                  <div className="flex items-center gap-3 mb-1">
                    <span className="text-sm font-mono font-bold text-cyan-400">{selectedIncident.id}</span>
                    <SeverityBadge severity={selectedIncident.severity} />
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-cyan-950 text-cyan-300 border border-cyan-800">
                      {selectedIncident.affectedAsset}
                    </span>
                  </div>
                  <h2 className="text-lg font-bold text-slate-100 font-sans">{selectedIncident.title}</h2>
                </div>

                <div className="flex items-center gap-3">
                  <select
                    value={selectedIncident.status}
                    onChange={(e) => handleStatusChange(selectedIncident.id, e.target.value)}
                    className="cyber-input py-1.5 text-xs font-mono font-bold bg-slate-950 text-cyan-300 border-cyan-500/40"
                  >
                    <option value="New">Status: New</option>
                    <option value="Investigating">Status: Investigating</option>
                    <option value="Contained">Status: Contained</option>
                    <option value="Resolved">Status: Resolved</option>
                    <option value="Closed">Status: Closed</option>
                  </select>

                  <button
                    onClick={() => navigate('/ai-analysis', { state: { incident: selectedIncident } })}
                    className="cyber-btn-primary py-1.5 px-3 text-xs"
                  >
                    <Sparkles className="w-3.5 h-3.5" /> Run AI Analysis
                  </button>
                </div>
              </div>

              {/* Description & Overview */}
              <div>
                <h4 className="text-xs font-mono text-slate-400 uppercase mb-1">Incident Overview & Scope</h4>
                <p className="text-xs text-slate-300 leading-relaxed font-sans">{selectedIncident.description}</p>
              </div>

              {/* MITRE & IOC Tags */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs">
                <div>
                  <h4 className="text-[10px] font-mono text-slate-500 uppercase mb-1">Mapped MITRE ATT&CK TTPs</h4>
                  <div className="flex flex-wrap gap-1">
                    {selectedIncident.mitreTechniques.map(t => (
                      <span key={t} className="px-2 py-0.5 rounded bg-slate-900 text-cyan-300 font-mono text-[10px] border border-cyan-900">
                        {t}
                      </span>
                    ))}
                  </div>
                </div>
                <div>
                  <h4 className="text-[10px] font-mono text-slate-500 uppercase mb-1">Associated Malicious IOCs</h4>
                  <div className="flex flex-wrap gap-1">
                    {selectedIncident.relatedIOCs.map(i => (
                      <span key={i} className="px-2 py-0.5 rounded bg-slate-900 text-rose-300 font-mono text-[10px] border border-rose-900 truncate max-w-[200px]">
                        {i}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {/* Attack Timeline Visual Graph */}
              <div>
                <h3 className="text-xs font-mono text-cyan-400 uppercase mb-3 flex items-center gap-2">
                  <Clock className="w-4 h-4" /> Correlated Attack Chronology & Timeline Graph
                </h3>

                <div className="relative pl-6 space-y-4 before:absolute before:left-2 before:top-2 before:bottom-2 before:w-0.5 before:bg-slate-800">
                  {selectedIncident.timeline.map((item, idx) => (
                    <div key={idx} className="relative flex items-start gap-3">
                      <div className={`absolute -left-6 top-1 w-2.5 h-2.5 rounded-full border-2 ${
                        item.type === 'alert' ? 'bg-rose-500 border-rose-900' :
                        item.type === 'analyst' ? 'bg-cyan-400 border-cyan-900' : 'bg-slate-600 border-slate-900'
                      }`}></div>
                      <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex-1 text-xs font-mono">
                        <div className="flex justify-between text-[10px] text-slate-500 mb-1">
                          <span>{item.time}</span>
                          <span className="uppercase">{item.type}</span>
                        </div>
                        <p className="text-slate-200">{item.event}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Add Analyst Investigation Note */}
              <form onSubmit={handleAddNote} className="pt-4 border-t border-slate-800 flex gap-2">
                <input
                  type="text"
                  placeholder="Add analyst investigation notes or findings..."
                  value={newNote}
                  onChange={(e) => setNewNote(e.target.value)}
                  className="flex-1 cyber-input text-xs"
                />
                <button type="submit" className="cyber-btn-secondary text-xs font-mono">
                  <MessageSquare className="w-4 h-4" /> Save Note
                </button>
              </form>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default Incidents;
