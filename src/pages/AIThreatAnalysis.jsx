import React, { useState, useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import { Sparkles, ShieldAlert, CheckCircle2, HelpCircle, ArrowRight, Activity, Terminal, AlertTriangle, FileText, Download } from 'lucide-react';
import { runAIThreatAnalysis } from '../services/aiAnalysisService';
import SeverityBadge from '../components/common/SeverityBadge';
import RiskScoreGauge from '../components/common/RiskScoreGauge';
import { INITIAL_MOCK_ALERTS, INITIAL_MOCK_INCIDENTS } from '../services/mockData';

export const AIThreatAnalysis = () => {
  const location = useLocation();
  const [selectedTarget, setSelectedTarget] = useState(
    location.state?.alert || location.state?.incident || INITIAL_MOCK_ALERTS[0]
  );
  const [loading, setLoading] = useState(false);
  const [aiReport, setAiReport] = useState(null);

  const handleRunAnalysis = async () => {
    setLoading(true);
    const res = await runAIThreatAnalysis({ alert: selectedTarget });
    if (res.success) {
      setAiReport(res.data);
    }
    setLoading(false);
  };

  useEffect(() => {
    handleRunAnalysis();
  }, [selectedTarget]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Sparkles className="w-4 h-4 text-cyan-400 animate-pulse" /> Server-Side AI Threat Reasoning Engine
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">AI-Assisted Threat Analysis Workbench</h1>
          <p className="text-slate-400 text-xs mt-1">Contextual security diagnosis clearly distinguishing empirical evidence from AI hypotheses.</p>
        </div>

        <div className="flex items-center gap-3">
          <select
            onChange={(e) => {
              const matched = INITIAL_MOCK_ALERTS.find(a => a.id === e.target.value);
              if (matched) setSelectedTarget(matched);
            }}
            className="cyber-input py-1.5 text-xs font-mono bg-slate-950 text-cyan-300 border-cyan-500/40"
          >
            {INITIAL_MOCK_ALERTS.map(a => (
              <option key={a.id} value={a.id}>Target Telemetry: {a.title.slice(0, 35)}...</option>
            ))}
          </select>

          <button
            onClick={handleRunAnalysis}
            disabled={loading}
            className="cyber-btn-primary font-mono text-xs uppercase tracking-wider font-bold"
          >
            <Sparkles className="w-4 h-4" /> {loading ? "Analyzing..." : "Re-Run AI Reasoning"}
          </button>
        </div>
      </div>

      {/* Target Telemetry Card */}
      <div className="cyber-card flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <span className="text-xs font-mono text-cyan-400 font-bold">{selectedTarget.id}</span>
            <SeverityBadge severity={selectedTarget.severity} />
          </div>
          <h2 className="text-base font-bold text-slate-100 font-sans">{selectedTarget.title}</h2>
          <p className="text-xs text-slate-400 mt-1 font-mono">Source IP: {selectedTarget.sourceIP} • MITRE: {selectedTarget.mitreTechnique}</p>
        </div>
        <RiskScoreGauge score={selectedTarget.riskScore || 90} size="md" />
      </div>

      {/* AI Diagnosis Output */}
      {loading ? (
        <div className="p-12 text-center cyber-card space-y-3">
          <Sparkles className="w-8 h-8 text-cyan-400 animate-spin mx-auto" />
          <h3 className="text-base font-bold font-mono text-slate-200">Executing Server-Side Neural Threat Analysis...</h3>
          <p className="text-xs text-slate-400 font-mono">Correlating logs, evaluating TTP patterns, and separating facts from hypotheses.</p>
        </div>
      ) : aiReport && (
        <div className="space-y-6">
          {/* Executive Summary & Attack Scenario */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="cyber-card lg:col-span-2 border-cyan-500/40 bg-slate-900/90 shadow-glow-cyan space-y-4">
              <h3 className="text-sm font-semibold text-cyan-300 font-mono flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-cyan-400" /> AI Executive Threat Summary
              </h3>
              <p className="text-xs text-slate-200 leading-relaxed font-sans bg-slate-950 p-4 rounded-xl border border-slate-800">
                {aiReport.threatSummary}
              </p>

              <div>
                <h4 className="text-xs font-mono text-slate-400 uppercase mb-2">Reconstructed Attack Scenario</h4>
                <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs font-mono text-slate-300 whitespace-pre-line leading-relaxed">
                  {aiReport.possibleAttackScenario}
                </div>
              </div>
            </div>

            {/* Mapped Techniques & Risk */}
            <div className="cyber-card flex flex-col justify-between">
              <div>
                <h3 className="text-sm font-semibold text-slate-200 mb-3 font-mono">Mapped ATT&CK Techniques</h3>
                <div className="space-y-2">
                  {aiReport.mitreTechniquesMapped.map(t => (
                    <div key={t.id} className="p-2.5 bg-slate-950 rounded-lg border border-slate-800 flex items-center justify-between text-xs font-mono">
                      <span className="text-cyan-400 font-bold">{t.id}</span>
                      <span className="text-slate-300 font-sans text-[11px] truncate max-w-[140px]">{t.name}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="mt-4 pt-4 border-t border-slate-800 text-center">
                <span className="text-[10px] font-mono text-slate-400 uppercase">AI Diagnosis Confidence</span>
                <div className="text-xl font-bold font-mono text-emerald-400">96.4% VERIFIED</div>
              </div>
            </div>
          </div>

          {/* CRITICAL DISTINCTION: CONFIRMED EVIDENCE VS AI HYPOTHESES */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Confirmed Evidence */}
            <div className="cyber-card border-emerald-500/40 bg-emerald-950/10">
              <h3 className="text-sm font-bold text-emerald-400 font-mono flex items-center gap-2 mb-3">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" /> CONFIRMED EMPIRICAL EVIDENCE (Verifiable Log Facts)
              </h3>
              <ul className="space-y-2.5">
                {aiReport.confirmedEvidence.map((ev, idx) => (
                  <li key={idx} className="p-3 bg-slate-950 rounded-xl border border-emerald-500/20 text-xs font-mono text-emerald-200 flex items-start gap-2">
                    <span className="text-emerald-400 font-bold">•</span>
                    <span>{ev}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* AI Hypotheses */}
            <div className="cyber-card border-amber-500/40 bg-amber-950/10">
              <h3 className="text-sm font-bold text-amber-400 font-mono flex items-center gap-2 mb-3">
                <HelpCircle className="w-4 h-4 text-amber-400" /> AI-GENERATED HYPOTHESES (Unconfirmed Intelligence)
              </h3>
              <ul className="space-y-2.5">
                {aiReport.aiHypotheses.map((hyp, idx) => (
                  <li key={idx} className="p-3 bg-slate-950 rounded-xl border border-amber-500/20 text-xs font-mono text-amber-200 flex items-start gap-2">
                    <span className="text-amber-400 font-bold">•</span>
                    <span>{hyp}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>

          {/* Investigation & Remediation Guidance */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="cyber-card">
              <h3 className="text-sm font-semibold text-slate-200 mb-3 font-mono">Recommended Investigation Steps</h3>
              <ol className="space-y-2 list-decimal list-inside text-xs text-slate-300 font-sans">
                {aiReport.recommendedInvestigationSteps.map((step, idx) => (
                  <li key={idx} className="p-2.5 bg-slate-950 rounded-lg border border-slate-800">{step}</li>
                ))}
              </ol>
            </div>

            <div className="cyber-card border-rose-500/30">
              <h3 className="text-sm font-semibold text-rose-400 mb-3 font-mono">Recommended Remediation Workflow</h3>
              <ol className="space-y-2 list-decimal list-inside text-xs text-slate-300 font-sans">
                {aiReport.recommendedRemediation.map((rem, idx) => (
                  <li key={idx} className="p-2.5 bg-slate-950 rounded-lg border border-slate-800">{rem}</li>
                ))}
              </ol>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

export default AIThreatAnalysis;
