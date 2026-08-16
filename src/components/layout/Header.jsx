import React, { useState } from 'react';
import { Shield, Bell, Search, User, LogOut, ChevronDown, Activity, Sparkles, Lock } from 'lucide-react';
import { getCurrentUserSession, logoutUser } from '../../services/authService';
import { useNavigate } from 'react-router-dom';

export const Header = ({ onSearchChange, activeAlertsCount = 6 }) => {
  const user = getCurrentUserSession();
  const navigate = useNavigate();
  const [dropdownOpen, setDropdownOpen] = useState(false);

  const handleLogout = async () => {
    await logoutUser();
    navigate('/login');
  };

  return (
    <header className="h-16 bg-[#090d16]/90 backdrop-blur-md border-b border-slate-800 px-6 flex items-center justify-between sticky top-0 z-40">
      {/* Search Input */}
      <div className="flex items-center gap-3 w-96">
        <div className="relative w-full">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search IOCs, CVEs, IPs, Hashes, Alerts..."
            onChange={(e) => onSearchChange && onSearchChange(e.target.value)}
            className="w-full bg-slate-900/80 border border-slate-700/80 rounded-lg pl-9 pr-4 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 transition-all placeholder:text-slate-500 font-mono"
          />
        </div>
      </div>

      {/* Right Header Status Controls */}
      <div className="flex items-center gap-5">
        {/* Live Threat Monitoring Status */}
        <div className="hidden lg:flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-mono">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping"></span>
          SOC Status: Active Defense
        </div>

        {/* Quick Link to AI Assistant */}
        <button 
          onClick={() => navigate('/ai-analysis')}
          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 hover:bg-cyan-500/20 text-xs font-medium transition-all shadow-glow-cyan"
        >
          <Sparkles className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
          AI Threat Workbench
        </button>

        {/* Alerts Bell */}
        <button 
          onClick={() => navigate('/alerts')}
          className="relative p-2 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-slate-200 transition-colors"
        >
          <Bell className="w-5 h-5" />
          {activeAlertsCount > 0 && (
            <span className="absolute top-1 right-1 w-4 h-4 rounded-full bg-rose-500 text-slate-950 font-mono text-[10px] font-bold flex items-center justify-center animate-pulse">
              {activeAlertsCount}
            </span>
          )}
        </button>

        {/* User Profile */}
        <div className="relative">
          <button
            onClick={() => setDropdownOpen(!dropdownOpen)}
            className="flex items-center gap-3 p-1.5 rounded-lg hover:bg-slate-800/80 transition-colors border border-transparent hover:border-slate-700"
          >
            <img
              src={user?.avatar || "https://api.dicebear.com/7.x/identicon/svg?seed=admin"}
              alt="Avatar"
              className="w-8 h-8 rounded-full border border-cyan-500/40 object-cover"
            />
            <div className="text-left hidden sm:block">
              <div className="text-xs font-semibold text-slate-200 leading-tight">{user?.name || "Analyst"}</div>
              <div className="text-[10px] font-mono text-cyan-400 uppercase tracking-wider">{user?.role || "analyst"}</div>
            </div>
            <ChevronDown className="w-4 h-4 text-slate-400" />
          </button>

          {dropdownOpen && (
            <div className="absolute right-0 mt-2 w-56 bg-slate-900 border border-slate-700 rounded-xl shadow-2xl py-2 z-50 text-xs">
              <div className="px-4 py-2 border-b border-slate-800">
                <p className="font-semibold text-slate-200">{user?.name}</p>
                <p className="text-slate-400 font-mono text-[11px] truncate">{user?.email}</p>
                <div className="mt-1.5 inline-block px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 font-mono text-[10px]">
                  Role: {user?.role}
                </div>
              </div>
              <button
                onClick={() => { setDropdownOpen(false); navigate('/settings'); }}
                className="w-full px-4 py-2 text-left hover:bg-slate-800 text-slate-300 flex items-center gap-2"
              >
                <User className="w-4 h-4 text-slate-400" /> Profile & Settings
              </button>
              <button
                onClick={handleLogout}
                className="w-full px-4 py-2 text-left hover:bg-rose-500/10 text-rose-400 flex items-center gap-2 border-t border-slate-800 mt-1"
              >
                <LogOut className="w-4 h-4" /> Sign Out
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};

export default Header;
