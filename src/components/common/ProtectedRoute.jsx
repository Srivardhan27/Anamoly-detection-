import React from 'react';
import { Navigate } from 'react-router-dom';
import { getCurrentUserSession } from '../../services/authService';

export const ProtectedRoute = ({ children, allowedRoles = [] }) => {
  const user = getCurrentUserSession();

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  if (allowedRoles.length > 0 && !allowedRoles.includes(user.role)) {
    return (
      <div className="p-8 text-center bg-slate-900 border border-rose-500/30 rounded-xl my-10 max-w-lg mx-auto">
        <div className="w-12 h-12 rounded-full bg-rose-500/10 text-rose-400 flex items-center justify-center mx-auto mb-4 font-mono font-bold text-xl">!</div>
        <h3 className="text-xl font-bold text-rose-400 mb-2">Access Restricted</h3>
        <p className="text-slate-400 text-sm mb-4">
          Your current role (<span className="text-cyan-400 font-mono">{user.role}</span>) does not have authorization to view this security module.
        </p>
        <p className="text-xs text-slate-500 font-mono">Required: {allowedRoles.join(', ')}</p>
      </div>
    );
  }

  return children;
};

export default ProtectedRoute;
