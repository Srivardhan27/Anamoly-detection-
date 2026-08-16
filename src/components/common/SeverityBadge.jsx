import React from 'react';

export const SeverityBadge = ({ severity }) => {
  const sevUpper = (severity || 'INFO').toUpperCase();

  let styleClass = "cyber-badge-info";
  if (sevUpper === 'CRITICAL') styleClass = "cyber-badge-critical";
  else if (sevUpper === 'HIGH') styleClass = "cyber-badge-high";
  else if (sevUpper === 'MEDIUM') styleClass = "cyber-badge-medium";
  else if (sevUpper === 'LOW') styleClass = "cyber-badge-low";

  return (
    <span className={`inline-flex items-center gap-1 font-mono ${styleClass}`}>
      <span className={`w-1.5 h-1.5 rounded-full ${
        sevUpper === 'CRITICAL' ? 'bg-rose-400 animate-ping' :
        sevUpper === 'HIGH' ? 'bg-amber-400' :
        sevUpper === 'MEDIUM' ? 'bg-yellow-300' : 'bg-emerald-400'
      }`}></span>
      {sevUpper}
    </span>
  );
};

export default SeverityBadge;
