import React, { useState } from 'react';
import { Settings, Key, ShieldCheck, Database, Server, UserCheck, Lock, CheckCircle2 } from 'lucide-react';
import { getCurrentUserSession } from '../services/authService';
import { isFirebaseConfigured } from '../firebase/config';

export const SettingsPage = () => {
  const activeUser = getCurrentUserSession();
  const [selectedRole, setSelectedRole] = useState(activeUser?.role || 'analyst');
  const [savedMsg, setSavedMsg] = useState('');

  const handleRoleSave = (role) => {
    setSelectedRole(role);
    const updated = { ...activeUser, role };
    localStorage.setItem('cybersentinel_active_user', JSON.stringify(updated));
    setSavedMsg(`Active user role updated to '${role.toUpperCase()}'.`);
    setTimeout(() => setSavedMsg(''), 3000);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/60 p-6 rounded-2xl border border-slate-800">
        <div>
          <div className="flex items-center gap-2 text-cyan-400 font-mono text-xs uppercase tracking-widest mb-1">
            <Settings className="w-4 h-4 text-cyan-400" /> Platform Infrastructure & Credential Security
          </div>
          <h1 className="text-2xl font-bold text-slate-100 tracking-tight">System Settings & Configuration</h1>
          <p className="text-slate-400 text-xs mt-1">Manage server-side API keys, Firebase project connections, and RBAC user permissions.</p>
        </div>
      </div>

      {savedMsg && (
        <div className="p-3 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs rounded-lg font-mono flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4" /> {savedMsg}
        </div>
      )}

      {/* Firebase Status */}
      <div className="cyber-card flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold text-slate-200 font-mono flex items-center gap-2">
            <Database className="w-4 h-4 text-cyan-400" /> Firebase Cloud Integration Status
          </h3>
          <p className="text-xs text-slate-400 mt-1">
            {isFirebaseConfigured 
              ? "Connected to live Firebase Cloud Services (Auth, Firestore, Hosting, Cloud Functions)."
              : "Running in Fallback Mode with realistic mock SOC telemetry dataset."}
          </p>
        </div>

        <span className={`px-3 py-1 rounded-full text-xs font-mono font-bold ${
          isFirebaseConfigured ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30' : 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/30'
        }`}>
          {isFirebaseConfigured ? "Firebase Connected" : "Local Fallback Ready"}
        </span>
      </div>

      {/* API Credentials Security */}
      <div className="cyber-card space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-200 font-mono flex items-center gap-2">
            <Lock className="w-4 h-4 text-amber-400" /> Server-Side API Secret Key Vault
          </h3>
          <p className="text-xs text-slate-400 mt-1">
            External API keys (VirusTotal, AbuseIPDB, AI Threat Models) are managed exclusively through Cloud Functions and environment variables. Zero credentials are exposed in frontend bundle code.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono">
          <div className="p-3 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
            <div className="text-slate-400 text-[10px]">VIRUSTOTAL_API_KEY</div>
            <div className="text-cyan-400 font-bold">•••••••••••••••• (Server Environment Configured)</div>
          </div>
          <div className="p-3 bg-slate-950 rounded-xl border border-slate-800 space-y-1">
            <div className="text-slate-400 text-[10px]">GEMINI_AI_REASONING_KEY</div>
            <div className="text-cyan-400 font-bold">•••••••••••••••• (Cloud Function Enforced)</div>
          </div>
        </div>
      </div>

      {/* Role-Based Access Control (RBAC) */}
      <div className="cyber-card space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-200 font-mono flex items-center gap-2">
            <UserCheck className="w-4 h-4 text-cyan-400" /> Role-Based Access Control (RBAC) Switcher
          </h3>
          <p className="text-xs text-slate-400 mt-1">
            Switch active test session role persona to test permission policies.
          </p>
        </div>

        <div className="grid grid-cols-3 gap-3 font-mono text-xs">
          <button
            onClick={() => handleRoleSave('admin')}
            className={`p-4 rounded-xl border text-left transition-all ${
              selectedRole === 'admin' ? 'border-cyan-500 bg-cyan-950/30 text-cyan-300 shadow-glow-cyan' : 'border-slate-800 bg-slate-950 text-slate-400'
            }`}
          >
            <div className="font-bold text-sm text-slate-100 mb-1">Administrator</div>
            <p className="text-[11px] font-sans text-slate-400">Full system access, rule creation, user administration, and deletion privileges.</p>
          </button>

          <button
            onClick={() => handleRoleSave('analyst')}
            className={`p-4 rounded-xl border text-left transition-all ${
              selectedRole === 'analyst' ? 'border-cyan-500 bg-cyan-950/30 text-cyan-300 shadow-glow-cyan' : 'border-slate-800 bg-slate-950 text-slate-400'
            }`}
          >
            <div className="font-bold text-sm text-slate-100 mb-1">Security Analyst</div>
            <p className="text-[11px] font-sans text-slate-400">Can view, triage alerts, create vulnerability records, and run AI investigations.</p>
          </button>

          <button
            onClick={() => handleRoleSave('viewer')}
            className={`p-4 rounded-xl border text-left transition-all ${
              selectedRole === 'viewer' ? 'border-cyan-500 bg-cyan-950/30 text-cyan-300 shadow-glow-cyan' : 'border-slate-800 bg-slate-950 text-slate-400'
            }`}
          >
            <div className="font-bold text-sm text-slate-100 mb-1">Auditor / Viewer</div>
            <p className="text-[11px] font-sans text-slate-400">Read-only dashboard metrics access. Restricts modification and deletion tools.</p>
          </button>
        </div>
      </div>
    </div>
  );
};

export default SettingsPage;
