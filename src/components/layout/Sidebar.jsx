import React from 'react';
import { NavLink } from 'react-router-dom';
import { 
  ShieldAlert, 
  LayoutDashboard, 
  Globe, 
  Search, 
  Bug, 
  Terminal, 
  AlertTriangle, 
  Flame, 
  Grid, 
  Sparkles, 
  BarChart3, 
  Server, 
  FileText, 
  Settings,
  ShieldCheck
} from 'lucide-react';

const NAV_ITEMS = [
  { path: '/', label: 'SOC Dashboard', icon: LayoutDashboard },
  { path: '/threat-intel', label: 'Threat Intelligence', icon: Globe },
  { path: '/ioc-analyzer', label: 'IOC Analyzer', icon: Search },
  { path: '/vulnerability-management', label: 'Vulnerability Mgmt', icon: Bug },
  { path: '/logs', label: 'Log Explorer', icon: Terminal },
  { path: '/alerts', label: 'Security Alerts', icon: AlertTriangle },
  { path: '/incidents', label: 'Incident Management', icon: Flame },
  { path: '/mitre-attack', label: 'MITRE ATT&CK', icon: Grid },
  { path: '/ai-analysis', label: 'AI Threat Analysis', icon: Sparkles, badge: 'AI' },
  { path: '/risk-analysis', label: 'Risk Posture', icon: BarChart3 },
  { path: '/assets', label: 'Asset Inventory', icon: Server },
  { path: '/reports', label: 'Security Reports', icon: FileText },
  { path: '/settings', label: 'Settings & API Keys', icon: Settings },
];

export const Sidebar = () => {
  return (
    <aside className="w-64 bg-[#090d16] border-r border-slate-800/80 flex flex-col justify-between h-screen sticky top-0 z-30 select-none">
      <div>
        {/* Brand Header */}
        <div className="h-16 px-6 flex items-center gap-3 border-b border-slate-800/80">
          <div className="w-9 h-9 rounded-lg bg-cyan-500/10 border border-cyan-500/40 flex items-center justify-center text-cyan-400 shadow-glow-cyan">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h1 className="font-mono font-bold text-base text-slate-100 tracking-wider flex items-center gap-1">
              CYBER<span className="text-cyan-400">SENTINEL</span>
            </h1>
            <p className="text-[10px] font-mono text-slate-400 tracking-widest uppercase">AI Threat Platform</p>
          </div>
        </div>

        {/* Navigation Section */}
        <nav className="p-4 space-y-1 overflow-y-auto max-h-[calc(100vh-8rem)]">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                className={({ isActive }) =>
                  `flex items-center justify-between px-3.5 py-2.5 rounded-lg text-xs font-medium transition-all duration-150 ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 shadow-glow-cyan font-semibold'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/50 border border-transparent'
                  }`
                }
              >
                <div className="flex items-center gap-3">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </div>
                {item.badge && (
                  <span className="px-1.5 py-0.5 rounded text-[9px] font-mono bg-cyan-500 text-slate-950 font-bold uppercase">
                    {item.badge}
                  </span>
                )}
              </NavLink>
            );
          })}
        </nav>
      </div>

      {/* Footer info */}
      <div className="p-4 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 bg-slate-950/40">
        <div className="flex items-center justify-between mb-1">
          <span>Engine Version</span>
          <span className="text-cyan-400">v2.4.0-PROD</span>
        </div>
        <div className="flex items-center justify-between text-slate-400">
          <span>Firebase Hosted</span>
          <span className="w-2 h-2 rounded-full bg-emerald-400 inline-block"></span>
        </div>
      </div>
    </aside>
  );
};

export default Sidebar;
