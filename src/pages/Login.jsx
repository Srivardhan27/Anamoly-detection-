import React, { useState } from 'react';
import { useNavigate, Link } from 'react-router-dom';
import { ShieldCheck, Lock, Mail, ArrowRight, UserCheck, KeyRound } from 'lucide-react';
import { loginUser, resetPassword } from '../services/authService';

export const Login = () => {
  const navigate = useNavigate();
  const [email, setEmail] = useState('analyst@sentinel.cyber');
  const [password, setPassword] = useState('password123');
  const [selectedRole, setSelectedRole] = useState('analyst');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  const handleLogin = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setMessage('');

    try {
      const res = await loginUser(email, password, selectedRole);
      if (res.success) {
        navigate('/');
      } else {
        setError('Authentication failed. Please verify credentials.');
      }
    } catch (err) {
      setError(err.message || 'Login error');
    } finally {
      setLoading(false);
    }
  };

  const handleQuickRoleSelect = (role, demoEmail) => {
    setSelectedRole(role);
    setEmail(demoEmail);
    setPassword('password123');
  };

  const handleResetPassword = async () => {
    if (!email) {
      setError('Please enter your email address to reset password.');
      return;
    }
    const res = await resetPassword(email);
    setMessage(res.message);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#070a12] p-4 radar-grid relative overflow-hidden">
      {/* Background glow graphics */}
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 w-96 h-96 bg-cyan-500/10 blur-[120px] rounded-full pointer-events-none"></div>

      <div className="w-full max-w-md bg-slate-900/90 border border-slate-800 backdrop-blur-xl rounded-2xl p-8 shadow-2xl z-10 relative">
        <div className="flex flex-col items-center text-center mb-6">
          <div className="w-12 h-12 rounded-xl bg-cyan-500/10 border border-cyan-500/40 flex items-center justify-center text-cyan-400 mb-3 shadow-glow-cyan">
            <ShieldCheck className="w-7 h-7" />
          </div>
          <h1 className="text-2xl font-bold font-mono tracking-wider text-slate-100">
            CYBER<span className="text-cyan-400">SENTINEL</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">Enterprise AI Threat Monitoring & SOC Platform</p>
        </div>

        {error && (
          <div className="mb-4 p-3 bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs rounded-lg font-mono">
            {error}
          </div>
        )}

        {message && (
          <div className="mb-4 p-3 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs rounded-lg font-mono">
            {message}
          </div>
        )}

        {/* Demo Role Selector Bar */}
        <div className="mb-6 bg-slate-950/80 p-3 rounded-xl border border-slate-800">
          <div className="text-[11px] font-mono text-slate-400 mb-2 flex items-center gap-1">
            <UserCheck className="w-3.5 h-3.5 text-cyan-400" /> Select Demo Role Persona:
          </div>
          <div className="grid grid-cols-3 gap-1.5 font-mono text-[11px]">
            <button
              type="button"
              onClick={() => handleQuickRoleSelect('admin', 'admin@sentinel.cyber')}
              className={`py-1.5 px-2 rounded font-semibold border transition-all ${
                selectedRole === 'admin' ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50' : 'bg-slate-900 text-slate-400 border-slate-800 hover:border-slate-700'
              }`}
            >
              Admin
            </button>
            <button
              type="button"
              onClick={() => handleQuickRoleSelect('analyst', 'analyst@sentinel.cyber')}
              className={`py-1.5 px-2 rounded font-semibold border transition-all ${
                selectedRole === 'analyst' ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50' : 'bg-slate-900 text-slate-400 border-slate-800 hover:border-slate-700'
              }`}
            >
              Analyst
            </button>
            <button
              type="button"
              onClick={() => handleQuickRoleSelect('viewer', 'viewer@sentinel.cyber')}
              className={`py-1.5 px-2 rounded font-semibold border transition-all ${
                selectedRole === 'viewer' ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/50' : 'bg-slate-900 text-slate-400 border-slate-800 hover:border-slate-700'
              }`}
            >
              Viewer
            </button>
          </div>
        </div>

        <form onSubmit={handleLogin} className="space-y-4">
          <div>
            <label className="block text-xs font-mono text-slate-400 mb-1.5">Email Address</label>
            <div className="relative">
              <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full cyber-input pl-9"
                placeholder="analyst@sentinel.cyber"
              />
            </div>
          </div>

          <div>
            <div className="flex justify-between items-center mb-1.5">
              <label className="block text-xs font-mono text-slate-400">Password</label>
              <button 
                type="button" 
                onClick={handleResetPassword}
                className="text-[11px] font-mono text-cyan-400 hover:underline"
              >
                Reset Password?
              </button>
            </div>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full cyber-input pl-9"
                placeholder="••••••••••••"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full cyber-btn-primary py-2.5 mt-2 text-sm tracking-wide uppercase font-mono font-bold"
          >
            {loading ? "Authenticating..." : "Access SOC Portal"}
            <ArrowRight className="w-4 h-4" />
          </button>
        </form>

        <div className="mt-6 pt-4 border-t border-slate-800/80 text-center text-xs text-slate-400">
          New Security Analyst?{' '}
          <Link to="/register" className="text-cyan-400 hover:underline font-semibold font-mono">
            Register Account
          </Link>
        </div>
      </div>
    </div>
  );
};

export default Login;
